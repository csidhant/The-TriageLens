"""Pre-registered matching rules: which finding matches which ground-truth item (plan p. 23).

Category. A finding's category is the categories.yaml key stored with it (set from the ZAP rule ID or the
built-in check); if that is "other", normalise.category_for(name, CWE, rule) decides. It maps to a
ground-truth category as follows; every other finding is unscored (listed, never counted):

    sqli -> sqli    xss -> xss    command_injection -> cmdi    path_traversal -> pathtraver
    cookies -> securecookie, only for a missing Secure flag (ZAP rule 10011, or CWE 614)

Endpoint. The path of the finding's URL equals the item's url (query string and fragment ignored).

Parameter. For injection categories the finding's parameter equals the item's parameter (case ignored);
a finding with no parameter does not match. For securecookie the reported parameter is the cookie the page
sets, not the input, so category and endpoint are enough.

Outcomes, per item: vulnerable and matched TP, vulnerable and unmatched FN, safe and matched FP, safe and
unmatched TN. A scored finding that matches no item is one more FP, counted once per distinct
(category, endpoint, parameter): cross-category findings at a ground-truth endpoint land here, and their
number is reported on its own. Several findings matching one item still make one outcome.

Systems. zap: the ZAP findings, every confidence. framework: ZAP plus built-in findings (the union; the
rules above de-duplicate). framework_ai: the framework's findings minus those the AI pipeline classes
False Positive; Needs Manual Verification, Potential and Likely stay reported, and so does any finding the
AI did not analyse. The AI judges each distinct (category, endpoint, parameter) once, on one
representative finding (highest severity, then confidence, then lowest id), and that class applies to all
findings with that key.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from triage import normalise

TO_GT = {"sqli": "sqli", "xss": "xss", "command_injection": "cmdi", "path_traversal": "pathtraver"}
INJECTION = frozenset(TO_GT.values())
SECURE_FLAG_RULES = frozenset({"10011"})
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
CONFIDENCE_ORDER = {"Confirmed": 0, "High": 1, "Medium": 2, "Low": 3}


def _get(f, key, default=""):
    try:
        v = f[key]
    except (KeyError, IndexError):
        return default
    return default if v is None else v


def cwes(f) -> list[int]:
    raw = _get(f, "cwe", "[]")
    vals = json.loads(raw) if isinstance(raw, str) else list(raw or [])
    return [int(x) for x in vals if str(x).isdigit()]


def gt_category(f) -> str | None:
    """The ground-truth category a finding speaks to, or None if it is unscored."""
    cat = _get(f, "category", "other")
    if cat == "other":
        c = cwes(f)
        rule = str(_get(f, "rule_id"))
        cat = normalise.category_for(str(_get(f, "name")), c[0] if c else None, rule if rule.isdigit() else None)
    if cat in TO_GT:
        return TO_GT[cat]
    if cat == "cookies" and (str(_get(f, "rule_id")) in SECURE_FLAG_RULES or 614 in cwes(f)):
        return "securecookie"
    return None


def endpoint(url: str) -> str:
    return urlsplit(url).path or "/"


def key_of(f) -> tuple[str, str, str] | None:
    gc = gt_category(f)
    if gc is None:
        return None
    return gc, endpoint(str(_get(f, "url"))), "" if gc == "securecookie" else str(_get(f, "param")).lower()


def key_text(k: tuple[str, str, str]) -> str:
    return "|".join(k)


def representatives(findings) -> dict[str, object]:
    """One finding per match key, for the AI pipeline (highest severity, then confidence, then lowest id)."""
    best: dict[str, object] = {}
    for f in findings:
        k = key_of(f)
        if k is None:
            continue
        t = key_text(k)
        rank = (SEVERITY_ORDER.get(_get(f, "severity"), 9), CONFIDENCE_ORDER.get(_get(f, "confidence"), 9), _get(f, "id", 0))
        if t not in best or rank < best[t][0]:
            best[t] = (rank, f)
    return {t: v[1] for t, v in best.items()}


@dataclass
class Outcome:
    category: str
    outcome: str                 # TP | FP | TN | FN
    gt_item_id: int | None
    matched_finding_id: int | None
    note: str = ""


@dataclass
class Scored:
    outcomes: list[Outcome] = field(default_factory=list)
    unscored: Counter = field(default_factory=Counter)        # category -> findings not scored
    unmatched_fp: int = 0                                     # scored findings that matched no item
    findings_in: int = 0
    findings_removed_by_ai: int = 0


def score(items, findings, scored_categories: set[str] | frozenset[str]) -> Scored:
    """Apply the rules to one system's findings. `items` are gt_items rows (or dicts)."""
    out = Scored(findings_in=len(findings))
    by_endpoint: dict[tuple[str, str], object] = {}
    for it in items:
        by_endpoint[(it["category"], it["url"])] = it
    hits: dict[int, list[int]] = {}
    unmatched: dict[tuple, int] = {}
    for f in findings:
        gc = gt_category(f)
        if gc is None or gc not in scored_categories:
            out.unscored[_get(f, "category", "other") if gc is None else gc] += 1
            continue
        ep = endpoint(str(_get(f, "url")))
        it = by_endpoint.get((gc, ep))
        ok = it is not None and (gc not in INJECTION or
                                 (str(_get(f, "param")).lower() == str(it["parameter"]).lower() and _get(f, "param") != ""))
        if ok:
            hits.setdefault(it["id"], []).append(int(_get(f, "id", 0)))
        else:
            k = key_of(f)
            unmatched.setdefault(k, int(_get(f, "id", 0)))
    for it in items:
        h = hits.get(it["id"])
        vuln = bool(it["is_vulnerable"])
        o = ("TP" if h else "FN") if vuln else ("FP" if h else "TN")
        out.outcomes.append(Outcome(it["category"], o, it["id"], min(h) if h else None))
    for k, fid in sorted(unmatched.items(), key=lambda kv: kv[1]):
        out.outcomes.append(Outcome(k[0], "FP", None, fid, f"matched no ground-truth item at {k[1]} ({k[2] or 'no parameter'})"))
    out.unmatched_fp = len(unmatched)
    return out


def ai_filter(findings, ai_level_by_key: dict[str, str]) -> tuple[list, int]:
    """framework_ai: drop findings whose key the AI pipeline classed False Positive."""
    kept, removed = [], 0
    for f in findings:
        k = key_of(f)
        if k is not None and ai_level_by_key.get(key_text(k)) == "False Positive":
            removed += 1
            continue
        kept.append(f)
    return kept, removed
