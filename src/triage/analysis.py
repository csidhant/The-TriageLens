"""Condition D, prompt v2.0: structured AI analysis of one finding (plan Module 5).

The model gets the finding's metadata, its evidence fields E1..En and retrieved background knowledge K1..Kn,
and must fill a fixed set of fields:

  condition_present        yes / no / unknown, with the evidence IDs and exact quotes that show it
  resource_sensitivity     public / authenticated / sensitive / unknown
  exploitability_evidence  exact quotes that show the issue can be used (an empty list means none)
  missing_evidence         what would still have to be seen to decide (an empty list means nothing)
  verdict                  genuine / false_positive / uncertain
  explanation, validation_step, remediation

The class (AI layer) is then decided by `classify`, plain code over those fields and the citation checker. It
can only return Likely, Potential, False Positive or Needs Manual Verification. "Confirmed" is not one of its
outputs: only a deterministic verifier or a person can confirm (see `levels.decide`).

The prompt text (SYSTEM and build_user) is frozen as v2.0: tests/test_module5.py holds its hash. Change
PROMPT_VERSION and the hash together, and never after a run on the study findings.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from triage import checker
from triage.evaluate import LLMClient, clean_reply
from triage.schema import Finding, Quotation

PROMPT_VERSION = "rag-2.0"

# What the AI layer may say. "Confirmed" is deliberately absent.
AI_LEVELS = ("Likely", "Potential", "False Positive", "Needs Manual Verification")

SYSTEM = """You are a web application security analyst triaging one scanner finding.
You do not decide whether the finding is confirmed; a person or a separate check does that.
Your job is to say what the evidence shows, what it does not show, and what is still missing.

Reply with ONE JSON object and nothing else, with exactly these keys:
{
  "condition_present": {"answer": "yes" | "no" | "unknown",
                        "evidence_ids": ["E1", ...],
                        "quotes": [{"evidence_id": "E1", "text": "exact text copied from that field"}]},
  "resource_sensitivity": "public" | "authenticated" | "sensitive" | "unknown",
  "exploitability_evidence": [{"evidence_id": "E2", "text": "exact text copied from that field"}],
  "missing_evidence": ["what a tester would still need to see to decide", ...],
  "verdict": "genuine" | "false_positive" | "uncertain",
  "explanation": "2 to 4 sentences on why",
  "validation_step": "one safe, non-destructive manual check a tester should run",
  "remediation": "how to fix it"
}

Rules:
- condition_present says whether the evidence fields show the condition the scanner reports. Cite the
  evidence IDs that show it and quote the exact text. If the evidence does not show it either way, answer "unknown".
- resource_sensitivity is about the affected page or data, judged only from the evidence. Use "unknown" if the
  evidence does not say.
- exploitability_evidence holds only quotes from the evidence that show the issue can actually be used.
  Leave it empty if there are none. Do not guess.
- missing_evidence lists every piece of information you would still need. Leave it empty only if the evidence
  is enough to decide.
- Only cite evidence IDs that appear in the message (E1, E2, ...). A quote must be copied character for
  character from the field it cites. Never cite a K entry.
- Reference knowledge entries (K1, K2, ...) describe known weaknesses in general. They are NOT evidence about
  this target. A resemblance to a known pattern is not proof.
- If the evidence is not enough to decide, the verdict is "uncertain".
- validation_step must not exploit anything or change data."""

RETRY_NOTE = ("Your previous reply was not a valid JSON object with the required keys. "
              "Reply again with only the JSON object.")

_OVERSTATE = ("confirmed", "definitely", "certainly vulnerable", "proven", "is exploitable")


class ConditionPresent(BaseModel):
    answer: Literal["yes", "no", "unknown"]
    evidence_ids: list[str] = Field(default_factory=list)
    quotes: list[Quotation] = Field(default_factory=list)


class AnalysisOutput(BaseModel):
    """What the model must return for prompt v2.0. Extra keys are ignored, so a reply cannot add a class."""

    condition_present: ConditionPresent
    resource_sensitivity: Literal["public", "authenticated", "sensitive", "unknown"]
    exploitability_evidence: list[Quotation] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    verdict: Literal["genuine", "false_positive", "uncertain"]
    explanation: str
    validation_step: str
    remediation: str

    @property
    def all_quotes(self) -> list[Quotation]:
        return list(self.condition_present.quotes) + list(self.exploitability_evidence)

    @property
    def missing(self) -> list[str]:
        return [m for m in self.missing_evidence if m and m.strip()]


SCHEMA = AnalysisOutput.model_json_schema()  # sent to servers that constrain output to a JSON schema


def parse(raw: str) -> AnalysisOutput:
    return AnalysisOutput.model_validate(json.loads(clean_reply(raw)))


def check(f: Finding, out: AnalysisOutput) -> checker.CheckResult:
    """The citation checker over every evidence ID and every quote the answer gives."""
    view = SimpleNamespace(cited_evidence=list(out.condition_present.evidence_ids), quotations=out.all_quotes)
    return checker.check(f, view)  # type: ignore[arg-type]


def header(f: Finding, reported_by: str = "") -> str:
    lines = [f"Alert: {f.name}", f"Request: {f.method} {f.url}"]
    if reported_by:
        lines.append(f"Reported by: {reported_by}")
    if f.parameter:
        lines.append(f"Parameter: {f.parameter}")
    if f.cwe:
        lines.append(f"CWE: {f.cwe}")
    if f.scanner_risk or f.scanner_confidence:
        lines.append(f"Scanner risk / confidence: {f.scanner_risk or '-'} / {f.scanner_confidence or '-'}")
    if f.description:
        lines.append(f"Description: {f.description[:800]}")
    return "\n".join(lines)


def build_user(f: Finding, hits: list, reported_by: str = "") -> str:
    lines = [header(f, reported_by), "", "Reference knowledge (general background, NOT evidence about this target):", ""]
    if not hits:
        lines.append("(no similar entry was found)")
    for i, h in enumerate(hits, 1):
        r = h.record
        lines.append(f"[K{i}] {r.title} ({r.source}, {r.category})")
        lines.append(f"  Summary: {r.summary}")
        if r.detection_indicators:
            lines.append(f"  How it shows up: {r.detection_indicators}")
        lines.append("")
    ev = "\n\n".join(f"[{e.id}] {e.kind}:\n{e.text}" for e in f.evidence) or "(this finding has no evidence fields)"
    lines += ["Evidence fields of this finding (cite by ID, quote exactly):", "", ev, "",
              "Fill in every key using only the evidence fields above."]
    return "\n".join(lines)


def classify(out: AnalysisOutput | None, chk: checker.CheckResult | None, category_mode: str = "") -> tuple[str, list[str]]:
    """The AI layer's class, decided by rules (plan Module 5). Never returns "Confirmed".

    Likely             verdict genuine, condition present "yes", at least one quote, every quote and ID passes
                       the checker, and missing_evidence is empty.
    Potential          verdict genuine but evidence is missing, a quote or ID fails the checker, there are no
                       quotes at all, or the condition is not shown as present.
    False Positive     verdict false_positive, condition present "no", with at least one quote that passes.
    Needs Manual Ver.  an invalid answer, "uncertain", a contradiction (genuine with condition "no", or
                       false_positive with condition "yes"), a false-positive call without checked quotes, or
                       any finding in an assisted-manual category.
    """
    flags: list[str] = []
    if out is None:
        return "Needs Manual Verification", ["the model's answer was not valid"]
    blob = " ".join([out.explanation, out.validation_step, out.remediation]).lower()
    if any(w in blob for w in _OVERSTATE):
        flags.append("the answer uses certainty language; the class ignores it")
    passed = chk is not None and chk.passed
    if chk is not None and not chk.passed:
        flags.append(f"citation check failed ({chk.failures} problem(s))")
    if category_mode == "assisted-manual":
        return "Needs Manual Verification", flags + ["assisted-manual category: a person must check it"]
    present, quotes = out.condition_present.answer, out.all_quotes
    if out.verdict == "uncertain":
        return "Needs Manual Verification", flags + ["the model answered uncertain"]
    if out.verdict == "genuine":
        if present == "no":
            return "Needs Manual Verification", flags + ["contradiction: verdict genuine but condition_present is no"]
        why = []
        if out.missing:
            why.append(f"missing evidence listed ({len(out.missing)})")
        if not passed:
            why.append("not every quote passed the checker")
        if not quotes:
            why.append("no quote supports it")
        if present != "yes":
            why.append("condition_present is not yes")
        return ("Potential", flags + why) if why else ("Likely", flags)
    # false_positive
    if present == "yes":
        return "Needs Manual Verification", flags + ["contradiction: verdict false positive but condition_present is yes"]
    if passed and quotes and present == "no":
        return "False Positive", flags
    return "Needs Manual Verification", flags + ["a false-positive call without checked quotes is not trusted"]


def analyse_one(client: LLMClient, model: str, f: Finding, hits: list, *, category_mode: str = "", reported_by: str = "",
                temperature: float = 0.2, seed: int | None = None, num_ctx: int = 8192) -> dict:
    """Ask the model once (one retry on invalid JSON), run the checker and classify. Nothing is stored here."""
    user = build_user(f, hits, reported_by)
    latency, raw, error, parsed = 0.0, "", None, None
    for attempt in (1, 2):
        msg = user if attempt == 1 else user + "\n\n" + RETRY_NOTE
        res = client.chat(model, SYSTEM, msg, temperature=temperature, seed=seed, num_ctx=num_ctx, json_mode=True,
                          schema=SCHEMA)
        latency += res.latency_s
        raw = res.content
        try:
            parsed = parse(raw)
            error = None
            break
        except (json.JSONDecodeError, ValidationError, TypeError) as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
    chk = check(f, parsed) if parsed is not None else None
    level, flags = classify(parsed, chk, category_mode)
    if error:
        flags.append(error)
    if level not in AI_LEVELS:  # the AI layer can never hold Confirmed (not an assert: -O would drop it)
        raise RuntimeError(f"the AI layer produced {level!r}")
    return {"finding_id": f.id, "valid": int(parsed is not None), "verdict": parsed.verdict if parsed else None,
            "classification": level, "flags": flags, "output": parsed.model_dump() if parsed else None,
            "checker": chk.to_dict() if chk else None, "latency_s": round(latency, 3),
            "retrieved": [{"id": h.record.id, "title": h.record.title, "source": h.record.source,
                           "tag": h.record.source_tag, "score": h.score, "why": h.why} for h in hits],
            "raw": raw[:20000]}


def recheck(f: Finding, output_json: str | None) -> dict | None:
    """Run the citation checker again on a stored answer (reports do this for every answer they show)."""
    if not output_json:
        return None
    try:
        out = AnalysisOutput.model_validate(json.loads(output_json))
    except (ValueError, ValidationError):
        return None
    return check(f, out).to_dict()
