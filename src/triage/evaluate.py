"""Evaluation harness (FR5, FR6, FR7; proposal 8.2).

For each finding x condition (B, C) x repeat: build the prompt, call the
model, validate the reply against TriageOutput (one retry on invalid JSON,
then the output is recorded as a failure, never silently fixed), run the
citation checker, and store everything in the register.

Safeguards:
- A full run refuses to start unless the labels are frozen in the register
  (`triage freeze`), and logs the labels' sha256 on every run.
- Runs are resumable: an interrupted overnight run continues where it stopped.
- `pilot=True` runs on the first N labelled findings and is flagged so that
  metrics ignore it (Week 6 pilot).
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Callable, Protocol

from pydantic import ValidationError

from triage import checker, prompts, register
from triage.llm import LLMResult
from triage.schema import Finding, TriageOutput


class LLMClient(Protocol):
    def chat(self, model: str, system: str, user: str, *, temperature: float, seed: int | None,
             num_ctx: int, json_mode: bool, schema: dict | None = None) -> LLMResult: ...

    def model_digest(self, model: str) -> str | None: ...


_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)
_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")


def clean_reply(raw: str) -> str:
    """Remove a Qwen-style <think> block and a ```json fence around the reply.

    Only wrapping is removed; the JSON itself is never edited (proposal 7.3).
    """
    text = _THINK.sub("", raw).strip()
    return _FENCE.sub("", text).strip()


def parse_output(raw: str) -> TriageOutput:
    return TriageOutput.model_validate(json.loads(clean_reply(raw)))


def triage_one(client: LLMClient, model: str, condition: str, finding: Finding, *,
               temperature: float, seed: int | None, num_ctx: int) -> dict:
    """Run one finding once, with at most one retry. Returns a row for register.store_output."""
    system, user = prompts.build(condition, finding)
    latency = 0.0
    prompt_tokens = output_tokens = 0
    raw = ""
    error = None
    parsed: TriageOutput | None = None
    for attempt in (1, 2):
        msg = user if attempt == 1 else user + "\n\n" + prompts.RETRY_NOTE
        res = client.chat(model, system, msg, temperature=temperature, seed=seed,
                          num_ctx=num_ctx, json_mode=True)
        latency += res.latency_s
        prompt_tokens += res.prompt_tokens or 0
        output_tokens += res.output_tokens or 0
        raw = res.content
        try:
            parsed = parse_output(raw)
            error = None
            break
        except (json.JSONDecodeError, ValidationError) as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
    row = dict(
        finding_id=finding.id, raw=raw, valid=int(parsed is not None), attempts=attempt,
        latency_s=round(latency, 3), prompt_tokens=prompt_tokens, output_tokens=output_tokens,
        error=error,
    )
    if parsed is not None:
        row["parsed_json"] = parsed.model_dump()
        row["verdict"] = parsed.verdict
        row["checker_json"] = checker.check(finding, parsed).to_dict()
    return row


def run_id_for(model: str, condition: str, repeat: int, pilot: bool) -> str:
    prefix = "pilot|" if pilot else ""
    return f"{prefix}{model}|{condition}|r{repeat}|p{prompts.PROMPT_VERSION}"


def run(conn: sqlite3.Connection, client: LLMClient, model: str, *,
        conditions: tuple[str, ...] = ("B", "C"), repeats: int = 3, temperature: float = 0.2,
        seed_base: int = 1000, num_ctx: int = 4096, pilot: bool = False, pilot_n: int = 10,
        progress: Callable[[str], None] = print) -> int:
    """Run the evaluation. Returns the number of new outputs stored."""
    labels_hash = register.labels_sha256(conn)
    labelled = register.labels(conn)
    if pilot:
        pool = register.findings(conn)
        targets = [f for f in pool if f.id in labelled][:pilot_n] or pool[:pilot_n]
    else:
        if not labels_hash:
            raise RuntimeError("labels are not frozen: run `triage freeze` before the evaluation")
        targets = register.findings(conn, ids=list(labelled))
    if not targets:
        raise RuntimeError("no findings to evaluate")

    digest = client.model_digest(model)
    stored = 0
    for condition in conditions:
        for repeat in range(1, repeats + 1):
            rid = run_id_for(model, condition, repeat, pilot)
            seed = seed_base + repeat
            register.start_run(conn, run_id=rid, model=model, model_digest=digest,
                               prompt_version=prompts.PROMPT_VERSION, condition=condition,
                               repeat=repeat, temperature=temperature, seed=seed, num_ctx=num_ctx,
                               labels_sha256=labels_hash, is_pilot=int(pilot))
            done = register.done_finding_ids(conn, rid)
            todo = [f for f in targets if f.id not in done]
            for i, f in enumerate(todo, 1):
                row = triage_one(client, model, condition, f, temperature=temperature,
                                 seed=seed, num_ctx=num_ctx)
                register.store_output(conn, run_id=rid, **row)
                stored += 1
                progress(f"[{condition} r{repeat}] {i}/{len(todo)} {f.id} "
                         f"valid={row['valid']} verdict={row.get('verdict')} {row['latency_s']}s")
            register.finish_run(conn, rid)
    return stored
