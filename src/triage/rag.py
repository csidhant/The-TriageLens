"""RAG-assisted analysis of one finding (brief modules 1 and 5).

Design rules (from the brief, enforced in code, not only in the prompt):

1. Evidence and knowledge are kept apart. The model sees the finding's own
   evidence as E1..En and retrieved knowledge as K1..Kn. Only E ids may be
   cited (the existing citation checker still runs); a K entry is background
   about a known weakness, never proof that this target has it.
2. The model never confirms. "Confirmed" is a classification that only a manual
   verification can give. The model's verdict maps to Likely, Potential,
   False Positive or Needs Manual Verification, and the mapping is plain code
   (classify), so a persuasive explanation cannot change it.
3. Three layers stay separate in the output: scanner evidence (the E fields),
   AI interpretation (the model's JSON) and manual verification (the frozen
   human label, when there is one).
4. This is a new, labelled condition ("D"). The frozen B and C results, labels
   and prompt v1.0 are never changed by it.

`run` now uses prompt v2.0 (analysis.py: structured fields and the Module 5 class
rules). The rag-1.0 builders and `classify` below stay so that the stored rag-1.0
answers can still be read and classified exactly as they were.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection

from pydantic import ValidationError

from triage import analysis, checker, kb, prompts
from triage.evaluate import LLMClient, parse_output
from triage.schema import Finding, TriageOutput

RAG_PROMPT_VERSION = "rag-1.0"

RAG_SYSTEM = prompts.SYSTEM + """
- Reference knowledge entries are labelled K1, K2 and so on. They describe known weaknesses in general. They are NOT evidence about this target. Never put a K id in cited_evidence or quotations; cite only E ids.
- A resemblance to a known attack pattern is not proof. Decide only from the evidence fields of this finding. Never say a vulnerability is confirmed.
- In the explanation, say which K entries the case resembles and how it differs.
- validation_step must be one safe, non-destructive manual check (no exploitation, no data changes)."""

CLASSES = ("Confirmed", "Likely", "Potential", "False Positive", "Needs Manual Verification")
_OVERSTATE = ("confirmed", "definitely", "certainly vulnerable", "proven", "is exploitable")


def build_user(f: Finding, hits: list[kb.Hit]) -> str:
    lines = [prompts._header(f), "", "Reference knowledge (general background, NOT evidence about this target):", ""]
    if not hits:
        lines.append("(no similar entry was found)")
    for i, h in enumerate(hits, 1):
        r = h.record
        lines.append(f"[K{i}] {r.title} ({r.source}, {r.category})")
        lines.append(f"  Summary: {r.summary}")
        if r.detection_indicators:
            lines.append(f"  How it shows up: {r.detection_indicators}")
        if r.remediation:
            lines.append(f"  Usual fix: {r.remediation}")
        lines.append("")
    ev = "\n\n".join(f"[{e.id}] {e.kind}:\n{e.text}" for e in f.evidence) or "(this finding has no evidence fields)"
    lines += ["Evidence fields of this finding (cite by ID, quote exactly):", "", ev, "",
              "Triage this finding using only the evidence fields above."]
    return "\n".join(lines)


def classify(out: TriageOutput | None, chk: checker.CheckResult | None, manual_label: str | None) -> tuple[str, list[str]]:
    """Map the model's verdict to one of the five classes, with flags that explain the choice."""
    flags: list[str] = []
    # manual_label is accepted for old callers but ignored: a label is its own layer (levels.final_level), and
    # this function, which reads model output, never returns "Confirmed".
    if out is None:
        return "Needs Manual Verification", ["the model's answer was not valid JSON"]
    text = out.explanation.lower()
    if any(w in text for w in _OVERSTATE):
        flags.append("the explanation uses certainty language; classification ignores it")
    if chk is not None and not chk.passed:
        flags.append("citation check failed")
    if out.verdict == "uncertain":
        return "Needs Manual Verification", flags + ["the model answered uncertain"]
    if out.verdict == "genuine":
        strong = (chk is None or chk.passed) and out.confidence >= 0.7 and bool(out.cited_evidence)
        return ("Likely", flags) if strong else ("Potential", flags + ["weak support: low confidence, no citation or failed check"])
    # false_positive
    if (chk is None or chk.passed) and out.cited_evidence:
        return "False Positive", flags
    return "Needs Manual Verification", flags + ["a false-positive call without checked evidence is not trusted"]


def analyse_one(client: LLMClient, model: str, f: Finding, hits: list[kb.Hit], *, temperature: float = 0.2,
                seed: int | None = None, num_ctx: int = 8192, manual_label: str | None = None) -> dict:
    user = build_user(f, hits)
    latency, raw, error, parsed = 0.0, "", None, None
    for attempt in (1, 2):
        msg = user if attempt == 1 else user + "\n\n" + prompts.RETRY_NOTE
        res = client.chat(model, RAG_SYSTEM, msg, temperature=temperature, seed=seed, num_ctx=num_ctx, json_mode=True)
        latency += res.latency_s
        raw = res.content
        try:
            parsed = parse_output(raw)
            error = None
            break
        except (json.JSONDecodeError, ValidationError) as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
    chk = checker.check(f, parsed) if parsed is not None else None
    klass, flags = classify(parsed, chk, manual_label)
    if error:
        flags.append(error)
    return {"finding_id": f.id, "valid": int(parsed is not None), "verdict": parsed.verdict if parsed else None,
            "classification": klass, "flags": flags, "output": parsed.model_dump() if parsed else None,
            "checker": chk.to_dict() if chk else None, "latency_s": round(latency, 3),
            "retrieved": [{"id": h.record.id, "title": h.record.title, "source": h.record.source,
                           "tag": h.record.source_tag, "score": h.score, "why": h.why} for h in hits],
            "raw": raw}


def _mode(f: Finding) -> str:
    """categories.yaml mode of a study finding (assisted-manual categories always need a person)."""
    from triage import normalise, scancats
    c = scancats.load().get(normalise.category_for(f.name, f.cwe, f.plugin_id))
    return c.mode if c else ""


def run(reg: sqlite3.Connection, kbc: sqlite3.Connection, client: LLMClient, model: str, *, ids: list[str] | None = None,
        k: int = 3, temperature: float = 0.2, seed: int = 1000, num_ctx: int = 8192, label: str = "D",
        exclude_tags: Collection[str] = kb.DEFAULT_EXCLUDE_TAGS) -> int:
    """Analyse working-set findings and store the results in the knowledge DB (never in the register).

    exclude_tags is the contamination guard: knowledge records with these source tags are never retrieved.
    It is part of the run id and stored with every row, so a result always says what was withheld."""
    from triage import register

    findings = register.findings(reg, ids=ids)
    embedder = kb.load_embedder(kbc).name
    revision = kb.content_revision(kbc)
    excluded = kb.tags_label(exclude_tags)
    run_id = (f"{model}|{label}|{analysis.PROMPT_VERSION}|{embedder}|{revision}|k{k}|t{temperature:g}|seed{seed}"
              f"|ctx{num_ctx}|ex:{excluded}")
    done = {r[0] for r in kbc.execute("SELECT finding_id FROM rag_analyses WHERE run_id = ?", (run_id,))}
    n = 0
    for f in findings:
        if f.id in done:
            continue
        hits = kb.retrieve_for_finding(kbc, f, k, exclude_tags=exclude_tags)
        mode = _mode(f)
        r = analysis.analyse_one(client, model, f, hits, category_mode=mode, temperature=temperature, seed=seed,
                                 num_ctx=num_ctx)  # the label is applied at display time, never while the model runs
        kbc.execute(
            "INSERT OR REPLACE INTO rag_analyses (run_id, finding_id, model, prompt_version, embedder, retrieved, valid, verdict,"
            " classification, output_json, checker_json, flags, latency_s, created_at, excluded_tags)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, f.id, model, analysis.PROMPT_VERSION, embedder, json.dumps(r["retrieved"]), r["valid"], r["verdict"],
             r["classification"], json.dumps(r["output"]), json.dumps(r["checker"]), json.dumps(r["flags"]),
             r["latency_s"], kb._now(), excluded))
        kbc.commit()
        n += 1
    return n
