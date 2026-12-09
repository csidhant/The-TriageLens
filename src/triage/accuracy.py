"""Triage accuracy of reported findings against the frozen labels (was called "detection accuracy"; plan p. 4 renames it).

What is measured, exactly
-------------------------
The ground truth is the frozen, hand-verified label of each finding in the
working set: genuine (a real vulnerability) or false_positive (not one).
Unverifiable labels are left out. For each "detector" the question is the
same: did it say "this finding is a real vulnerability"?

    TP  labelled genuine, detector says genuine
    FP  labelled false_positive, detector says genuine
    TN  labelled false_positive, detector says not genuine
    FN  labelled genuine, detector says not genuine

"Uncertain" counts as NOT claiming a vulnerability (so it is a TN for a false
positive and an FN for a genuine one). The number of uncertain answers is
reported next to the metrics so it is visible.

    accuracy  = (TP + TN) / (TP + TN + FP + FN)
    precision = TP / (TP + FP)
    recall    = TP / (TP + FN)
    F1        = 2 * precision * recall / (precision + recall)
    FPR       = FP / (FP + TN)          FNR = FN / (FN + TP)

A metric whose denominator is zero is None ("n/a"), never 0 or 1.

What this does NOT measure: vulnerabilities that no tool reported at all. The
working set only holds findings that a scanner or a manual test raised, so a
detector's real miss rate on a full application would need a list of every
known vulnerability in the application. That is stated on the page.
"""

from __future__ import annotations

from dataclasses import dataclass

from triage.categories import categorise
from triage.parsers.zap import condition_a_verdict
from triage.schema import Finding


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    uncertain: int = 0

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.tn + self.fn


def _div(a: float, b: float) -> float | None:
    return a / b if b else None


def metrics_of(c: Counts) -> dict:
    precision = _div(c.tp, c.tp + c.fp)
    recall = _div(c.tp, c.tp + c.fn)
    f1 = None if precision is None or recall is None or (precision + recall) == 0 else 2 * precision * recall / (precision + recall)
    return {"n": c.n, "tp": c.tp, "fp": c.fp, "tn": c.tn, "fn": c.fn, "uncertain": c.uncertain,
            "accuracy": _div(c.tp + c.tn, c.n), "precision": precision, "recall": recall, "f1": f1,
            "fpr": _div(c.fp, c.fp + c.tn), "fnr": _div(c.fn, c.fn + c.tp)}


def tally(rows: list[tuple[str, str | None]]) -> Counts:
    """rows = [(label, detector says)]; a detector that has no answer for a finding is skipped by the caller."""
    c = Counts()
    for label, says in rows:
        if label not in ("genuine", "false_positive"):
            continue
        flagged = says == "genuine"
        if says == "uncertain":
            c.uncertain += 1
        if label == "genuine":
            c.tp += flagged
            c.fn += not flagged
        else:
            c.fp += flagged
            c.tn += not flagged
    return c


DETECTORS = (
    ("scanner", "ZAP confidence (condition A)"),
    ("framework", "Framework without AI (keeps every finding)"),
    ("B", "Framework with AI, alert only (B)"),
    ("C", "Framework with AI, evidence grounded (C)"),
)


def detector_answers(f: Finding, verdicts: dict[str, str]) -> dict[str, str | None]:
    """What each detector says about one finding. None = the detector has no answer."""
    a = condition_a_verdict(f)
    return {"scanner": a, "framework": "genuine", "B": verdicts.get("B"), "C": verdicts.get("C")}


def evaluate(findings: list[Finding], labels: dict[str, str], verdicts: dict[str, dict[str, str]]) -> dict:
    """Overall and per-category metrics for every detector.

    verdicts[finding_id] = {"B": majority verdict, "C": majority verdict}
    """
    answers = {f.id: detector_answers(f, verdicts.get(f.id, {})) for f in findings}
    out: dict = {"overall": {}, "by_category": {}, "categories": []}
    cats = sorted({categorise(f) for f in findings if labels.get(f.id) in ("genuine", "false_positive")})
    out["categories"] = cats
    for key, _name in DETECTORS:
        rows = [(labels[f.id], answers[f.id][key]) for f in findings
                if f.id in labels and answers[f.id][key] is not None]
        out["overall"][key] = metrics_of(tally(rows))
        out["by_category"][key] = {}
        for cat in cats:
            r = [(labels[f.id], answers[f.id][key]) for f in findings
                 if f.id in labels and answers[f.id][key] is not None and categorise(f) == cat]
            out["by_category"][key][cat] = metrics_of(tally(r))
    return out
