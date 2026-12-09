"""Finding schema and LLM output contract (proposal section 7.3).

A Finding is one scanner alert instance (or one Burp saved item) with its
evidence split into numbered fields E1..En. The model may only cite those IDs,
and the citation checker (checker.py) tests every quotation against them.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

# Large bodies are cut to this many characters around the scanner's evidence
# string, so prompts stay short (Liu et al., 2024).
EXCERPT_CHARS = 1500


class SourceTool(str, Enum):
    ZAP = "zap"
    BURP = "burp"


class Label(str, Enum):
    """Ground-truth labels from proposal section 8.1."""

    GENUINE = "genuine"
    FALSE_POSITIVE = "false_positive"
    UNVERIFIABLE = "unverifiable"


class Evidence(BaseModel):
    id: str  # "E1", "E2", ...
    kind: str  # e.g. "request_line", "response_body_excerpt"
    text: str


class Finding(BaseModel):
    id: str
    source: SourceTool
    name: str
    description: str = ""
    url: str
    method: str = "GET"
    parameter: str = ""
    cwe: int | None = None
    owasp_category: str | None = None  # OWASP Top 10:2025, filled in later
    scanner_risk: str | None = None  # Informational / Low / Medium / High
    scanner_confidence: str | None = None  # False Positive / Low / Medium / High / Confirmed
    plugin_id: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    # Ids of other findings merged into this one by dedup.merge (FR3).
    merged_ids: list[str] = Field(default_factory=list)

    def evidence_by_id(self) -> dict[str, Evidence]:
        return {e.id: e for e in self.evidence}


class LabelledFinding(BaseModel):
    finding_id: str
    label: Label
    wstg_test: str  # e.g. "WSTG-INPV-01"
    notes: str  # what was checked and what the result was
    labelled_at: str  # ISO date


def excerpt_around(text: str, needle: str, width: int = EXCERPT_CHARS) -> str:
    """Return at most `width` characters of `text`, centred on `needle` if present."""
    if len(text) <= width:
        return text
    pos = text.find(needle) if needle else -1
    if pos < 0:
        return text[:width]
    start = max(0, pos + len(needle) // 2 - width // 2)
    start = min(start, len(text) - width)
    return text[start : start + width]


def number_evidence(fields: list[tuple[str, str]]) -> list[Evidence]:
    """Number non-empty (kind, text) pairs as E1..En in the order given."""
    out: list[Evidence] = []
    for kind, text in fields:
        if text and text.strip():
            out.append(Evidence(id=f"E{len(out) + 1}", kind=kind, text=text))
    return out


# ---- Output contract (FR5) -------------------------------------------------


class Quotation(BaseModel):
    evidence_id: str
    text: str


class TriageOutput(BaseModel):
    """What the model must return, as JSON, for one finding."""

    verdict: Literal["genuine", "false_positive", "uncertain"]
    explanation: str
    cited_evidence: list[str] = Field(default_factory=list)
    quotations: list[Quotation] = Field(default_factory=list)
    validation_step: str
    remediation: str
    confidence: float = Field(ge=0.0, le=1.0)
