"""Citation checker (FR6, proposal 7.3).

For one finding and one model output it reports:
- unknown_ids: cited evidence IDs that the finding does not have
- quote_unknown_ids: quotations whose evidence_id does not exist
- quotes_not_found: quotations that are not an exact substring of the field they cite

Matching rule (a decision to state in the report): before comparing, runs of
whitespace are collapsed to one space on both sides, because models often
re-flow line breaks. Nothing else is normalised: case and punctuation must match.

The checker catches fabricated evidence, not misreadings of real evidence,
which is why a sample is also scored by hand.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from triage.schema import Finding, TriageOutput


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


@dataclass
class CheckResult:
    n_cited: int = 0
    n_quotes: int = 0
    unknown_ids: list[str] = field(default_factory=list)
    quote_unknown_ids: list[str] = field(default_factory=list)
    quotes_not_found: list[dict] = field(default_factory=list)

    @property
    def failures(self) -> int:
        return len(self.unknown_ids) + len(self.quote_unknown_ids) + len(self.quotes_not_found)

    @property
    def passed(self) -> bool:
        return self.failures == 0

    @property
    def failure_rate(self) -> float:
        """Failures per checkable item (citations + quotations); 0 when there are none."""
        total = self.n_cited + self.n_quotes
        return self.failures / total if total else 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(failures=self.failures, passed=self.passed, failure_rate=self.failure_rate)
        return d


def check(finding: Finding, output: TriageOutput) -> CheckResult:
    fields = finding.evidence_by_id()
    res = CheckResult(n_cited=len(output.cited_evidence), n_quotes=len(output.quotations))
    for cid in output.cited_evidence:
        if cid not in fields:
            res.unknown_ids.append(cid)
    for q in output.quotations:
        ev = fields.get(q.evidence_id)
        if ev is None:
            res.quote_unknown_ids.append(q.evidence_id)
        elif not q.text.strip() or _norm(q.text) not in _norm(ev.text):
            res.quotes_not_found.append({"evidence_id": q.evidence_id, "text": q.text[:200]})
    return res
