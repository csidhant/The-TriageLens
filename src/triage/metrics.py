"""Metrics and statistics for SQ1 to SQ4 (proposal 8.3).

Pure Python, so it runs anywhere. If SciPy is installed, the Wilcoxon test
uses scipy.stats.wilcoxon; otherwise a normal approximation with tie
correction (fine at n of about 30 to 60). Each result says which was used.

Scoring rules (state them in the report):
- Majority verdict of the repeats. With no strict majority, or when outputs
  were invalid, the majority is "uncertain".
- "uncertain" is never correct for accuracy, and is reported separately as
  the abstention rate.
- Unverifiable labels are left out of accuracy (proposal 8.1).
- The positive class for precision and recall is false_positive, because the
  task is spotting scanner false positives.
- The automatic unsupported-claim rate only sees citations and quotations.
  Condition B has no evidence to cite, so its automatic rate is near zero by
  construction; H1 is therefore tested on the MANUAL claim rates, and the
  automatic rate is reported descriptively.
"""

from __future__ import annotations

import json
import math
import random
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass

CLASSES = ("genuine", "false_positive")


# ---- verdicts ------------------------------------------------------------------


def majority(verdicts: list[str | None]) -> str:
    votes = Counter(v or "uncertain" for v in verdicts)
    top, n = votes.most_common(1)[0]
    return top if n > len(verdicts) / 2 else "uncertain"


@dataclass
class ClassMetrics:
    n: int
    accuracy: float
    abstained: float
    precision_fp: float
    recall_fp: float
    f1_fp: float
    f1_genuine: float
    macro_f1: float
    confusion: dict  # confusion[true][pred]


def _f1(p: float, r: float) -> float:
    return 2 * p * r / (p + r) if p + r else 0.0


def classification(pairs: list[tuple[str, str]]) -> ClassMetrics:
    """pairs = [(true label, predicted verdict)], unverifiable labels already removed."""
    conf: dict = {t: Counter() for t in CLASSES}
    for t, p in pairs:
        conf[t][p] += 1
    n = len(pairs)
    correct = sum(1 for t, p in pairs if t == p)

    def prf(cls: str) -> tuple[float, float, float]:
        tp = sum(1 for t, p in pairs if t == cls and p == cls)
        pred = sum(1 for _, p in pairs if p == cls)
        actual = sum(1 for t, _ in pairs if t == cls)
        prec = tp / pred if pred else 0.0
        rec = tp / actual if actual else 0.0
        return prec, rec, _f1(prec, rec)

    p_fp, r_fp, f_fp = prf("false_positive")
    _, _, f_g = prf("genuine")
    return ClassMetrics(
        n=n, accuracy=correct / n if n else 0.0,
        abstained=sum(1 for _, p in pairs if p not in CLASSES) / n if n else 0.0,
        precision_fp=p_fp, recall_fp=r_fp, f1_fp=f_fp, f1_genuine=f_g, macro_f1=(f_fp + f_g) / 2,
        confusion={t: dict(c) for t, c in conf.items()},
    )


# ---- tests ---------------------------------------------------------------------


def mcnemar_exact(correct_x: list[bool], correct_y: list[bool]) -> dict:
    """Exact (binomial) McNemar test on paired correctness. b: x right, y wrong; c: x wrong, y right."""
    b = sum(1 for x, y in zip(correct_x, correct_y) if x and not y)
    c = sum(1 for x, y in zip(correct_x, correct_y) if y and not x)
    n = b + c
    if n == 0:
        p = 1.0
    else:
        tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / 2**n
        p = min(1.0, 2 * tail)
    odds_ratio = (c + 0.5) / (b + 0.5)  # Haldane correction; >1 favours y
    return {"b_x_only": b, "c_y_only": c, "p_value": p, "odds_ratio_y_vs_x": odds_ratio}


def _ranks(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    return ranks


def wilcoxon_signed_rank(x: list[float], y: list[float]) -> dict:
    """Paired test of x vs y; zero differences dropped. Effect size: matched-pairs rank-biserial r."""
    diffs = [b - a for a, b in zip(x, y) if b - a != 0]
    n = len(diffs)
    if n == 0:
        return {"n_nonzero": 0, "p_value": 1.0, "rank_biserial": 0.0, "method": "no differences"}
    ranks = _ranks([abs(d) for d in diffs])
    w_plus = sum(r for r, d in zip(ranks, diffs) if d > 0)
    w_minus = sum(r for r, d in zip(ranks, diffs) if d < 0)
    r_rb = (w_plus - w_minus) / (w_plus + w_minus)  # >0 means y > x
    try:
        from scipy.stats import wilcoxon  # type: ignore

        p = float(wilcoxon(x, y, zero_method="wilcox").pvalue)
        method = "scipy.stats.wilcoxon"
    except ImportError:
        mean = n * (n + 1) / 4
        ties = Counter(abs(d) for d in diffs)
        var = n * (n + 1) * (2 * n + 1) / 24 - sum(t**3 - t for t in ties.values()) / 48
        w = min(w_plus, w_minus)
        z = (w - mean + 0.5) / math.sqrt(var) if var > 0 else 0.0
        p = min(1.0, 2 * 0.5 * math.erfc(abs(z) / math.sqrt(2)))
        method = "normal approximation"
    return {"n_nonzero": n, "w_plus": w_plus, "w_minus": w_minus, "p_value": p,
            "rank_biserial": r_rb, "method": method}


def bootstrap_ci(values: list[float], *, reps: int = 10000, seed: int = 7, alpha: float = 0.05) -> tuple:
    """Percentile bootstrap CI of the mean of `values` (e.g. 1/0 correctness, or paired differences)."""
    if not values:
        return (float("nan"), float("nan"))
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choice(values) for _ in range(n)) / n for _ in range(reps))
    return (means[int(reps * alpha / 2)], means[int(reps * (1 - alpha / 2)) - 1])


def cohen_kappa(a: list, b: list) -> float:
    n = len(a)
    if n == 0:
        return float("nan")
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / n**2
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


# ---- per-finding summaries from the register --------------------------------------


def per_finding(rows, labels: dict[str, str]) -> dict:
    """Group output rows -> {(condition, finding_id): summary}."""
    groups: dict = defaultdict(list)
    for r in rows:
        groups[(r["condition"], r["finding_id"])].append(r)
    out = {}
    for (cond, fid), rs in groups.items():
        verdicts = [r["verdict"] if r["valid"] else None for r in rs]
        rates, any_fail = [], []
        for r in rs:
            if r["checker_json"]:
                c = json.loads(r["checker_json"])
                rates.append(c["failure_rate"])
                any_fail.append(c["failures"] > 0)
        out[(cond, fid)] = {
            "label": labels.get(fid),
            "verdicts": verdicts,
            "majority": majority(verdicts),
            "stable": len(set(verdicts)) == 1 and verdicts[0] is not None,
            "auto_rate": statistics.mean(rates) if rates else 0.0,
            "any_checker_failure": any(any_fail),
            "latency": [r["latency_s"] for r in rs],
            "valid": [r["valid"] for r in rs],
            "attempts": [r["attempts"] for r in rs],
        }
    return out
