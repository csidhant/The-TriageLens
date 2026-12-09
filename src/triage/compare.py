"""Compare two sets of findings (Module 4): live scans, imports and the study register alike.

Every side is first put into the unified format (scanfindings.ScanFinding, one severity and confidence scale,
CWE looked up from the name when the tool gave none, a categories.yaml category). Findings are never matched
on the alert name alone. For each pair across the two sides a score is computed:

    same CWE, or same category                0.4
                                              (an unclassified finding's category is its rule ID or name)
    same normalised endpoint                  0.3   dedup.normalise_path: host dropped, id-like segments as {id}
    same parameter (both empty counts)        0.2
    overlapping evidence string               0.1   one contains the other, or a shared run of 12+ characters

Pairs are taken greedily from the highest score; a pair counts as a match at 0.7 or above, and each finding is
used at most once. When scores tie, a pair with the same CWE and then the more similar names goes first, so
"CSP missing" pairs with "CSP missing" rather than with another header finding on the same page. Every pair keeps
its score and the parts that made it, so a reviewer can see why two findings matched.

Buckets: common, only in A, only in B, severity differences, confidence differences, evidence differences, and
possible false positives (matched findings where one side has Low confidence, unmatched Low-confidence findings,
and anything a tool itself marked as a false positive).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from difflib import SequenceMatcher

from triage import normalise
from triage.categories import categorise
from triage.dedup import normalise_path
from triage.scanfindings import ScanFinding
from triage.schema import Finding

MATCH_AT = 0.7
WEIGHTS = {"cwe_or_category": 0.4, "endpoint": 0.3, "parameter": 0.2, "evidence": 0.1}
EVIDENCE_RUN = 12


def endpoint(url: str) -> str:
    return normalise_path(url)


def _norm(text: str) -> str:
    return " ".join((text or "").lower().split())


def evidence_overlap(a: str, b: str) -> bool:
    ea, eb = _norm(a), _norm(b)
    if not ea or not eb:
        return False
    if ea in eb or eb in ea:
        return True
    m = SequenceMatcher(None, ea, eb, autojunk=False).find_longest_match(0, len(ea), 0, len(eb))
    return m.size >= EVIDENCE_RUN


def category_key(f: ScanFinding) -> str:
    """The category used for matching. A finding no category fits ('other', no CWE) is its own category: its
    rule ID, or its normalised name when there is none. So an unclassified finding can still match the same
    rule (and a scan still matches itself 100%), but two different unclassified findings never share the 0.4."""
    if f.category != "other":
        return f.category
    return "other:" + (f.rule_id or " ".join(f.name.lower().split()))


def score(a: ScanFinding, b: ScanFinding) -> tuple[float, dict[str, float]]:
    """The match score and its parts."""
    parts = {}
    if set(a.cwe) & set(b.cwe) or category_key(a) == category_key(b):
        parts["cwe_or_category"] = WEIGHTS["cwe_or_category"]
    if endpoint(a.url) == endpoint(b.url):
        parts["endpoint"] = WEIGHTS["endpoint"]
    if a.param.strip() == b.param.strip():
        parts["parameter"] = WEIGHTS["parameter"]
    if evidence_overlap(a.evidence_match, b.evidence_match):
        parts["evidence"] = WEIGHTS["evidence"]
    return round(sum(parts.values()), 2), parts


def explain(parts: dict[str, float], a: ScanFinding, b: ScanFinding) -> str:
    why = []
    if "cwe_or_category" in parts:
        shared = sorted(set(a.cwe) & set(b.cwe))
        why.append(f"CWE-{shared[0]}" if shared else f"category {category_key(a)}")
    if "endpoint" in parts:
        why.append(f"endpoint {endpoint(a.url)}")
    if "parameter" in parts:
        why.append(f"parameter {a.param}" if a.param else "no parameter on either")
    if "evidence" in parts:
        why.append("evidence overlaps")
    return ", ".join(why)


@dataclass
class Pair:
    a: ScanFinding
    b: ScanFinding
    score: float
    parts: dict[str, float]
    why: str
    severity_differs: bool
    confidence_differs: bool
    evidence_note: str


@dataclass
class Comparison:
    label_a: str
    label_b: str
    common: list[Pair] = field(default_factory=list)
    only_a: list[ScanFinding] = field(default_factory=list)
    only_b: list[ScanFinding] = field(default_factory=list)
    n_a: int = 0
    n_b: int = 0

    @property
    def severity_differences(self) -> list[Pair]:
        return [p for p in self.common if p.severity_differs]

    @property
    def confidence_differences(self) -> list[Pair]:
        return [p for p in self.common if p.confidence_differs]

    @property
    def evidence_differences(self) -> list[Pair]:
        return [p for p in self.common if p.evidence_note]

    @property
    def possible_false_positives(self) -> list[tuple[str, ScanFinding, str]]:
        out = []
        for p in self.common:
            for side, f, other in ((self.label_a, p.a, p.b), (self.label_b, p.b, p.a)):
                if f.tool_false_positive:
                    out.append((side, f, "the tool itself marked it as a false positive"))
                elif f.confidence == "Low":
                    out.append((side, f, "matched, but this side rates it Low confidence"))
        for side, items in ((self.label_a, self.only_a), (self.label_b, self.only_b)):
            for f in items:
                if f.tool_false_positive:
                    out.append((side, f, "found by one side only, and the tool marked it as a false positive"))
                elif f.confidence == "Low":
                    out.append((side, f, "found by one side only, with Low confidence"))
        return out

    @property
    def overlap(self) -> float:
        """Matched pairs / all distinct findings (matched pairs counted once). 1.0 when a set is compared with itself."""
        union = len(self.common) + len(self.only_a) + len(self.only_b)
        return len(self.common) / union if union else 0.0


def _evidence_note(a: ScanFinding, b: ScanFinding, parts) -> str:
    ha, hb = bool(a.evidence_match or a.evidence_response), bool(b.evidence_match or b.evidence_response)
    if ha and not hb:
        return "only A has evidence"
    if hb and not ha:
        return "only B has evidence"
    if a.evidence_match and b.evidence_match and "evidence" not in parts:
        return "the evidence strings differ"
    return ""


def compare(a: list[ScanFinding], b: list[ScanFinding], label_a: str = "A", label_b: str = "B") -> Comparison:
    scored = []
    for i, fa in enumerate(a):
        for j, fb in enumerate(b):
            sc, parts = score(fa, fb)
            if sc >= MATCH_AT:
                same_cwe = bool(set(fa.cwe) & set(fb.cwe))
                name_sim = SequenceMatcher(None, fa.name.lower(), fb.name.lower()).ratio()
                scored.append((-sc, not same_cwe, -name_sim, i, j, sc, parts))
    scored.sort(key=lambda t: t[:5])
    used_a, used_b = set(), set()
    out = Comparison(label_a, label_b, n_a=len(a), n_b=len(b))
    for *_k, i, j, sc, parts in scored:
        if i in used_a or j in used_b:
            continue
        used_a.add(i)
        used_b.add(j)
        fa, fb = a[i], b[j]
        sa, sb = normalise.severity_rank(fa.severity), normalise.severity_rank(fb.severity)
        ca, cb = normalise.confidence_rank(fa.confidence), normalise.confidence_rank(fb.confidence)
        out.common.append(Pair(fa, fb, sc, parts, explain(parts, fa, fb), sa is not None and sb is not None and sa != sb,
                               ca is not None and cb is not None and ca != cb, _evidence_note(fa, fb, parts)))
    out.only_a = [f for i, f in enumerate(a) if i not in used_a]
    out.only_b = [f for j, f in enumerate(b) if j not in used_b]
    return out


def by_category(cmp: Comparison) -> list[dict]:
    """Counts per category: common, only A, only B."""
    rows: dict[str, dict] = {}

    def row(cat):
        return rows.setdefault(cat, {"category": cat, "common": 0, "only_a": 0, "only_b": 0})
    for p in cmp.common:
        row(p.a.category)["common"] += 1
    for f in cmp.only_a:
        row(f.category)["only_a"] += 1
    for f in cmp.only_b:
        row(f.category)["only_b"] += 1
    return sorted(rows.values(), key=lambda r: (-(r["common"] + r["only_a"] + r["only_b"]), r["category"]))


def _brief(f: ScanFinding) -> dict:
    return {k: v for k, v in asdict(f).items() if k not in ("evidence_request", "evidence_response", "remediation")}


def to_json(cmp: Comparison) -> dict:
    """The whole comparison with every score and its parts, for download and review."""
    return {
        "label_a": cmp.label_a, "label_b": cmp.label_b, "n_a": cmp.n_a, "n_b": cmp.n_b, "overlap": round(cmp.overlap, 4),
        "match_at": MATCH_AT, "weights": WEIGHTS,
        "common": [{"score": p.score, "parts": p.parts, "why": p.why, "severity_differs": p.severity_differs,
                    "confidence_differs": p.confidence_differs, "evidence_note": p.evidence_note,
                    "a": _brief(p.a), "b": _brief(p.b)} for p in cmp.common],
        "only_a": [_brief(f) for f in cmp.only_a], "only_b": [_brief(f) for f in cmp.only_b],
        "possible_false_positives": [{"side": s, "reason": r, "finding": _brief(f)} for s, f, r in cmp.possible_false_positives],
    }


def related(f: Finding, others: list[Finding], k: int = 5) -> list[tuple[Finding, float, str]]:
    """Other findings that probably share a cause with `f`, with a score and the reason.

    Same category is required. Same endpoint adds 0.5, same CWE 0.3, same parameter 0.2.
    A score under 0.3 is not shown. This is a lookup aid, not evidence that two findings are the same issue.
    """
    cat, path = categorise(f), normalise_path(f.url)
    out = []
    for o in others:
        if o.id == f.id or categorise(o) != cat:
            continue
        score, why = 0.0, []
        if normalise_path(o.url) == path:
            score += 0.5
            why.append("same endpoint")
        if f.cwe is not None and f.cwe == o.cwe:
            score += 0.3
            why.append(f"CWE-{f.cwe}")
        if f.parameter and f.parameter == o.parameter:
            score += 0.2
            why.append(f"parameter {f.parameter}")
        if score >= 0.3:
            out.append((o, round(score, 2), ", ".join(why)))
    out.sort(key=lambda t: (-t[1], t[0].name, t[0].id))
    return out[:k]
