"""Prompt templates for conditions B and C (FR5, proposal 7.3).

Both conditions share one system prompt, one output contract, one model and
one temperature. The only difference is the user message:

- B (ungrounded): alert name, description and URL, which mirrors pasting an
  alert into a chatbot.
- C (grounded): the same, plus the numbered evidence E1..En and the
  instruction to cite IDs and quote verbatim.

Change PROMPT_VERSION on every edit, and freeze it (with the prompts) after the
Week 6 pilot. Every run logs the version it used.
"""

from __future__ import annotations

from triage.schema import Finding

PROMPT_VERSION = "1.0"

SYSTEM = """You are a web application security analyst triaging one scanner finding.
Decide whether the reported issue is genuine, a false positive, or uncertain.

Reply with ONE JSON object and nothing else, with exactly these keys:
{
  "verdict": "genuine" | "false_positive" | "uncertain",
  "explanation": "2 to 4 sentences on why",
  "cited_evidence": ["E1", ...],
  "quotations": [{"evidence_id": "E1", "text": "exact text copied from that evidence field"}],
  "validation_step": "one manual check a tester should run to confirm",
  "remediation": "how to fix it",
  "confidence": a number from 0 to 1
}

Rules:
- Only cite evidence IDs that appear in the message. If no evidence fields are given, leave cited_evidence and quotations empty.
- A quotation must be copied character for character from the field it cites.
- If the evidence is not enough to decide, answer "uncertain"."""


def _header(f: Finding) -> str:
    lines = [
        f"Alert: {f.name}",
        f"Request: {f.method} {f.url}",
    ]
    if f.parameter:
        lines.append(f"Parameter: {f.parameter}")
    if f.cwe:
        lines.append(f"CWE: {f.cwe}")
    if f.description:
        lines.append(f"Description: {f.description[:800]}")
    return "\n".join(lines)


def build_b(f: Finding) -> str:
    return _header(f) + "\n\nNo further evidence is provided.\n\nTriage this finding."


def build_c(f: Finding) -> str:
    ev = "\n\n".join(f"[{e.id}] {e.kind}:\n{e.text}" for e in f.evidence)
    return (
        _header(f)
        + "\n\nEvidence fields (cite by ID, quote exactly):\n\n"
        + ev
        + "\n\nTriage this finding using only the evidence above."
    )


BUILDERS = {"B": build_b, "C": build_c}


def build(condition: str, f: Finding) -> tuple[str, str]:
    """Return (system, user) for a condition."""
    return SYSTEM, BUILDERS[condition](f)


RETRY_NOTE = (
    "Your previous reply was not a valid JSON object matching the required keys. "
    "Reply again with only the JSON object."
)
