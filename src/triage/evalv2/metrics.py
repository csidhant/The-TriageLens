"""Detection metrics from raw outcomes (supervisor's formulas; plan p. 23).

    accuracy  = (TP + TN) / (TP + TN + FP + FN)
    precision = TP / (TP + FP)        recall = TP / (TP + FN)
    F1        = 2 * precision * recall / (precision + recall)
    FPR       = FP / (FP + TN)        FNR    = FN / (FN + TP)

When a denominator is 0 the value is None and `reasons` says why; pages print "n/a" with that reason,
never 0% or 100%. Metrics are always recomputed from stored outcomes, never stored themselves.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

from triage import metrics as statmetrics

NAMES = ("accuracy", "precision", "recall", "f1", "fpr", "fnr")


@dataclass
class Result:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    values: dict = field(default_factory=dict)
    reasons: dict = field(default_factory=dict)
    ci: dict = field(default_factory=dict)      # 95% Wilson interval (low, high) per proportion; F1 has none

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.tn + self.fn


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials (sensible at 0 and n, unlike the plain +/- formula)."""
    if n <= 0:
        raise ValueError("n must be positive")
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def compute(tp: int, fp: int, tn: int, fn: int) -> Result:
    r = Result(tp, fp, tn, fn)

    def div(name, a, b, why):
        if b:
            r.values[name] = a / b
            r.ci[name] = wilson(a, b)
        else:
            r.values[name] = None
            r.reasons[name] = why

    div("accuracy", tp + tn, tp + tn + fp + fn, "no outcomes")
    div("precision", tp, tp + fp, "the system reported nothing in this category (TP + FP = 0)")
    div("recall", tp, tp + fn, "no vulnerable items (TP + FN = 0)")
    div("fpr", fp, fp + tn, "no safe items and no unmatched findings (FP + TN = 0)")
    div("fnr", fn, fn + tp, "no vulnerable items (FN + TP = 0)")
    p, rc = r.values["precision"], r.values["recall"]
    if p is None or rc is None:
        r.values["f1"] = None
        r.reasons["f1"] = "precision or recall is n/a"
    elif p + rc == 0:
        r.values["f1"] = None
        r.reasons["f1"] = "precision and recall are both 0"
    else:
        r.values["f1"] = 2 * p * rc / (p + rc)
    return r


def from_outcomes(outcomes) -> Result:
    c = Counter(o["outcome"] if not hasattr(o, "outcome") else o.outcome for o in outcomes)
    return compute(c["TP"], c["FP"], c["TN"], c["FN"])


def by_category(outcomes) -> dict[str, Result]:
    groups: dict[str, list] = {}
    for o in outcomes:
        cat = o["category"] if not hasattr(o, "category") else o.category
        groups.setdefault(cat, []).append(o)
    return {k: from_outcomes(v) for k, v in sorted(groups.items())}


def fmt(r: Result, name: str) -> str:
    v = r.values.get(name)
    return "n/a" if v is None else f"{100 * v:.1f}%"


def paired_items(outcomes_x, outcomes_y) -> dict:
    """H6-style paired comparison on the ground-truth items both systems were scored on (unmatched FPs have no
    pair and are left out): exact McNemar on per-item correctness (TP and TN are correct)."""
    def per_item(outs):
        return {o["gt_item_id"]: o["outcome"] in ("TP", "TN") for o in outs if o["gt_item_id"] is not None}
    a, b = per_item(outcomes_x), per_item(outcomes_y)
    common = sorted(set(a) & set(b))
    res = statmetrics.mcnemar_exact([a[i] for i in common], [b[i] for i in common])
    res["items"] = len(common)
    return res
