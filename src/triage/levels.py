"""Five-level classification and the executive summary (brief module 5).

Levels: Confirmed, Likely, Potential, False Positive, Needs Manual Verification.

Three layers are kept apart for every finding:
  scanner evidence   what ZAP or Burp reported (risk, confidence, the evidence fields)
  AI interpretation  the model's verdict mapped to a level by rag.classify (plain code)
  manual verification the frozen human label

Rules
  * "Confirmed" comes only from a manual "genuine" label. The model can never produce it.
  * A manual "false_positive" label sets the final level to False Positive and says so.
  * A finding with several repeats gets the most common level; a tie, or an invalid answer
    counted against it, falls to Needs Manual Verification.
  * A finding the chosen condition never analysed is shown as "Not analysed", not guessed.
The summary text below is produced by code from these counts. No model writes it.

Scan findings (plan Module 5) use `decide`: the AI layer (analysis.classify, never Confirmed) is overridden by a
deterministic verifier or by a person's verification, and only those two can give Confirmed.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from dataclasses import dataclass, field

from pydantic import ValidationError

from triage import rag
from triage.categories import categorise
from triage.schema import Finding, TriageOutput

LEVELS = rag.CLASSES  # Confirmed, Likely, Potential, False Positive, Needs Manual Verification
NOT_ANALYSED = "Not analysed"
_RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}


class _Chk:
    def __init__(self, passed: bool):
        self.passed = passed


def level_of_output(parsed_json: str | None, checker_json: str | None, valid: bool) -> tuple[str, list[str]]:
    """AI-only level for one stored model output."""
    if not valid or not parsed_json:
        return "Needs Manual Verification", ["the model's answer was not valid JSON"]
    try:
        out = TriageOutput.model_validate(json.loads(parsed_json))
    except (ValueError, ValidationError):
        return "Needs Manual Verification", ["the stored answer could not be read"]
    chk = None
    if checker_json:
        c = json.loads(checker_json)
        chk = _Chk(c.get("failures", 0) == 0)
    return rag.classify(out, chk, None)  # manual label is applied later, as its own layer


def most_common_level(levels: list[str]) -> str:
    if not levels:
        return NOT_ANALYSED
    ranked = Counter(levels).most_common()
    if len(ranked) > 1 and ranked[0][1] == ranked[1][1]:
        return "Needs Manual Verification"
    return ranked[0][0]


def final_level(ai_level: str, manual_label: str | None) -> tuple[str, str]:
    """(final level, which layer decided it)."""
    if manual_label == "genuine":
        return "Confirmed", "manual verification"
    if manual_label == "false_positive":
        return "False Positive", "manual verification"
    return ai_level, "AI interpretation" if ai_level != NOT_ANALYSED else "none"


@dataclass
class Row:
    finding: Finding
    category: str
    ai_level: str
    final: str
    decided_by: str
    manual_label: str | None
    confidence: float | None
    flags: list[str] = field(default_factory=list)
    n_outputs: int = 0


def rows_from_register(reg: sqlite3.Connection, findings: list[Finding], labels: dict[str, str], condition: str) -> list[Row]:
    per: dict[str, list[tuple[str, list[str], float | None]]] = {}
    q = ("SELECT o.finding_id, o.parsed_json, o.checker_json, o.valid FROM outputs o JOIN runs r USING (run_id) "
         "WHERE r.is_pilot = 0 AND r.condition = ?")
    for r in reg.execute(q, (condition,)):
        lvl, flags = level_of_output(r["parsed_json"], r["checker_json"], bool(r["valid"]))
        conf = None
        if r["parsed_json"]:
            try:
                conf = float(json.loads(r["parsed_json"]).get("confidence"))
            except (TypeError, ValueError):
                conf = None
        per.setdefault(r["finding_id"], []).append((lvl, flags, conf))
    return _rows(findings, labels, per)


def rows_from_rag(kbc: sqlite3.Connection, findings: list[Finding], labels: dict[str, str]) -> list[Row]:
    per: dict[str, list[tuple[str, list[str], float | None]]] = {}
    # The fullest run (most findings), newest first on a tie: a later one-finding run from the finding page
    # must not hide a full run.
    latest = kbc.execute("SELECT run_id FROM rag_analyses GROUP BY run_id ORDER BY COUNT(*) DESC, MAX(created_at) DESC LIMIT 1").fetchone()
    if latest:
        for r in kbc.execute("SELECT finding_id, classification, flags, output_json FROM rag_analyses WHERE run_id = ?", (latest[0],)):
            conf = None
            try:
                conf = float(json.loads(r["output_json"] or "null")["confidence"])
            except (TypeError, ValueError, KeyError):
                pass
            per.setdefault(r["finding_id"], []).append((r["classification"], json.loads(r["flags"] or "[]"), conf))
    return _rows(findings, labels, per)


def _rows(findings, labels, per) -> list[Row]:
    rows = []
    for f in findings:
        items = per.get(f.id, [])
        ai = most_common_level([i[0] for i in items])
        manual = labels.get(f.id)
        final, by = final_level(ai, manual)
        flags = sorted({fl for i in items for fl in i[1]})
        if manual == "false_positive" and ai not in ("False Positive", NOT_ANALYSED):
            flags.append(f"the AI said {ai}; manual verification found a false positive")
        confs = [i[2] for i in items if i[2] is not None]
        rows.append(Row(f, categorise(f), ai, final, by, manual, sum(confs) / len(confs) if confs else None, flags, len(items)))
    return rows


def risk_rank(r: Row) -> tuple:
    return (_RISK_ORDER.get(r.finding.scanner_risk or "", 9), -(r.confidence or 0), r.finding.name)


def summarise(rows: list[Row], source_label: str) -> dict:
    counts = Counter(r.final for r in rows)
    analysed = [r for r in rows if r.final != NOT_ANALYSED]
    n = len(analysed)
    by_cat: dict[str, Counter] = {}
    for r in analysed:
        by_cat.setdefault(r.category, Counter())[r.final] += 1
    priority = sorted([r for r in analysed if r.final in ("Confirmed", "Likely")], key=risk_rank)[:5]
    manual_n = sum(1 for r in analysed if r.decided_by == "manual verification")
    parts = [f"{n} findings were triaged using {source_label}."]
    if n:
        parts.append(", ".join(f"{counts[l]} {l}" for l in LEVELS if counts[l]) + ".")
        parts.append(f"{manual_n} of these levels come from manual verification; the rest are the AI's interpretation, "
                     "which is advisory and can be wrong.")
        if counts["Needs Manual Verification"]:
            parts.append(f"{counts['Needs Manual Verification']} findings need a person to verify them before anything is claimed.")
        if priority:
            parts.append(f"Review first: {', '.join(r.finding.name for r in priority[:3])}.")
    if counts[NOT_ANALYSED]:
        parts.append(f"{counts[NOT_ANALYSED]} findings were not analysed by this condition.")
    return {"n": n, "counts": {l: counts[l] for l in LEVELS}, "not_analysed": counts[NOT_ANALYSED],
            "by_category": {c: {l: v[l] for l in LEVELS} for c, v in sorted(by_cat.items(), key=lambda kv: -sum(kv[1].values()))},
            "priority": priority, "text": " ".join(parts), "manual_n": manual_n}


# ---- scan findings: AI layer, verifier and manual verification (plan Module 5) ----------------------

VERIFIER_RESULTS = ("reproduced", "absent", "inconclusive")
MANUAL_RESULTS = ("genuine", "false_positive")


@dataclass
class Decision:
    final: str
    decided_by: str              # "manual verification" | "verifier" | "AI interpretation" | "category rule" | "none"
    who: str = ""
    when: str = ""
    notes: list[str] = field(default_factory=list)


def decide(ai_level: str | None, verifications: list, category_mode: str = "") -> Decision:
    """Final class of a scan finding from its three layers.

    verifications: rows with kind ('verifier' | 'manual'), result, by_user, at, in the order they were made.
    1. The latest manual verification wins: genuine -> Confirmed, false_positive -> False Positive.
    2. Else the latest conclusive verifier result: reproduced -> Confirmed, absent -> False Positive.
    3. Else an assisted-manual category -> Needs Manual Verification.
    4. Else the AI layer (Likely, Potential, False Positive, Needs Manual Verification), or Not analysed.
    An AI layer that claims "Confirmed" (or anything unknown) is not trusted: Needs Manual Verification.
    """
    notes: list[str] = []
    manual = [v for v in verifications if v["kind"] == "manual" and v["result"] in MANUAL_RESULTS]
    verifier = [v for v in verifications if v["kind"] == "verifier" and v["result"] in ("reproduced", "absent")]
    ai = ai_level or NOT_ANALYSED
    if ai not in rag.CLASSES[1:] + (NOT_ANALYSED,):
        notes.append(f"the AI layer held {ai!r}, which it may not; treated as Needs Manual Verification")
        ai = "Needs Manual Verification"
    if manual:
        m = manual[-1]
        final = "Confirmed" if m["result"] == "genuine" else "False Positive"
        if verifier and (verifier[-1]["result"] == "reproduced") != (final == "Confirmed"):
            notes.append(f"the verifier said {verifier[-1]['result']}; the person's verification decides")
        if ai not in (NOT_ANALYSED, final) and not (ai == "Likely" and final == "Confirmed"):
            notes.append(f"the AI said {ai}; manual verification found {final}")
        return Decision(final, "manual verification", m["by_user"], m["at"], notes)
    if verifier:
        v = verifier[-1]
        final = "Confirmed" if v["result"] == "reproduced" else "False Positive"
        if ai not in (NOT_ANALYSED, final) and not (ai == "Likely" and final == "Confirmed"):
            notes.append(f"the AI said {ai}; the verifier found {final}")
        return Decision(final, "verifier", v["by_user"], v["at"], notes)
    if category_mode == "assisted-manual":
        return Decision("Needs Manual Verification", "category rule", notes=notes + ["assisted-manual category"])
    return Decision(ai, "AI interpretation" if ai != NOT_ANALYSED else "none", notes=notes)
