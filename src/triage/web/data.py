"""Read-only views of the evaluation register for the dashboard.

The register is opened with SQLite's mode=ro, so nothing on the dashboard can
change findings, labels, runs, outputs or scores.
"""

from __future__ import annotations

import json
import sqlite3
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from triage import metrics
from triage.schema import Finding


def connect_ro(path: str | Path) -> sqlite3.Connection:
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"register not found: {p}")
    conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _count(conn, sql: str, params: tuple = ()) -> int:
    try:
        return conn.execute(sql, params).fetchone()[0]
    except sqlite3.Error:
        return 0


def overview(conn: sqlite3.Connection) -> dict:
    labels = Counter(r[0] for r in conn.execute("SELECT label FROM labels"))
    by_source = Counter(r[0] for r in conn.execute("SELECT source FROM findings"))
    runs = conn.execute("SELECT * FROM runs WHERE is_pilot = 0 ORDER BY condition, repeat").fetchall()
    pilot_runs = _count(conn, "SELECT COUNT(*) FROM runs WHERE is_pilot = 1")
    per_cond = {}
    for row in conn.execute(
            "SELECT r.condition, COUNT(*) n, SUM(o.valid) valid, AVG(o.latency_s) mean_s "
            "FROM outputs o JOIN runs r USING (run_id) WHERE r.is_pilot = 0 GROUP BY r.condition ORDER BY r.condition"):
        per_cond[row["condition"]] = dict(row)
    first = runs[0] if runs else None
    return {
        "raw_findings": _count(conn, "SELECT COUNT(*) FROM raw_findings"),
        "raw_by_source": dict(Counter(r[0] for r in conn.execute("SELECT source FROM raw_findings"))),
        "findings": sum(by_source.values()),
        "by_source": dict(by_source),
        "verification_items": _count(conn, "SELECT COUNT(*) FROM verification_items"),
        "labels": dict(labels),
        "labels_total": sum(labels.values()),
        "labels_sha256": (conn.execute("SELECT DISTINCT labels_sha256 FROM labels").fetchone() or [None])[0],
        "runs": len(runs),
        "pilot_runs": pilot_runs,
        "models": sorted({r["model"] for r in runs}),
        "digests": sorted({r["model_digest"] or "" for r in runs}),
        "prompt_versions": sorted({r["prompt_version"] for r in runs}),
        "temperature": first["temperature"] if first else None,
        "per_condition": per_cond,
        "outputs": sum(v["n"] for v in per_cond.values()),
        "valid": sum(v["valid"] or 0 for v in per_cond.values()),
        "scores": dict(Counter(r[0] for r in conn.execute("SELECT round FROM manual_scores"))),
    }


def finding_rows(conn: sqlite3.Connection) -> list[dict]:
    labels = {r["finding_id"]: dict(r) for r in conn.execute("SELECT * FROM labels")}
    out_rows = conn.execute(
        "SELECT o.finding_id, o.verdict, o.valid, o.checker_json, r.condition FROM outputs o "
        "JOIN runs r USING (run_id) WHERE r.is_pilot = 0").fetchall()
    votes: dict = defaultdict(list)
    fails: dict = defaultdict(bool)
    for r in out_rows:
        votes[(r["condition"], r["finding_id"])].append(r["verdict"] if r["valid"] else None)
        if r["checker_json"]:
            fails[(r["condition"], r["finding_id"])] |= json.loads(r["checker_json"]).get("failures", 0) > 0
    rows = []
    for rec in conn.execute("SELECT id, json FROM findings ORDER BY rowid"):
        f = Finding.model_validate_json(rec["json"])
        lab = labels.get(f.id, {})
        row = {"id": f.id, "name": f.name, "source": f.source.value, "method": f.method, "url": f.url,
               "risk": f.scanner_risk or "", "confidence": f.scanner_confidence or "", "cwe": f.cwe,
               "label": lab.get("label", ""), "evidence": len(f.evidence)}
        for c in ("B", "C"):
            v = votes.get((c, f.id))
            row[c] = metrics.majority(v) if v else ""
            row[c + "_checker_fail"] = fails.get((c, f.id), False)
        rows.append(row)
    return rows


def finding_detail(conn: sqlite3.Connection, fid: str) -> dict | None:
    rec = conn.execute("SELECT json FROM findings WHERE id = ?", (fid,)).fetchone()
    if rec is None:
        return None
    f = Finding.model_validate_json(rec["json"])
    lab = conn.execute("SELECT * FROM labels WHERE finding_id = ?", (fid,)).fetchone()
    outs = []
    for r in conn.execute(
            "SELECT o.*, r.condition, r.repeat, r.model, r.prompt_version, r.seed FROM outputs o "
            "JOIN runs r USING (run_id) WHERE o.finding_id = ? AND r.is_pilot = 0 ORDER BY r.condition, r.repeat", (fid,)):
        parsed = json.loads(r["parsed_json"]) if r["parsed_json"] else None
        checker = json.loads(r["checker_json"]) if r["checker_json"] else None
        outs.append({"condition": r["condition"], "repeat": r["repeat"], "seed": r["seed"], "valid": bool(r["valid"]),
                     "latency": r["latency_s"], "verdict": r["verdict"], "parsed": parsed, "checker": checker,
                     "error": r["error"]})
    verifications = conn.execute("SELECT method, url, status, note FROM verification_items WHERE finding_id = ?", (fid,)).fetchall()
    return {"f": f, "label": dict(lab) if lab else None, "outputs": outs, "verifications": verifications}


def run_rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT r.*, COUNT(o.finding_id) n, SUM(o.valid) valid, AVG(o.latency_s) mean_s FROM runs r "
        "LEFT JOIN outputs o USING (run_id) GROUP BY r.run_id ORDER BY r.is_pilot DESC, r.started_at").fetchall()


def latency_summary(conn: sqlite3.Connection) -> dict:
    out = {}
    for c in ("B", "C"):
        xs = [r[0] for r in conn.execute(
            "SELECT o.latency_s FROM outputs o JOIN runs r USING (run_id) WHERE r.is_pilot = 0 AND r.condition = ? "
            "AND o.latency_s IS NOT NULL", (c,))]
        if xs:
            out[c] = {"median": statistics.median(xs), "mean": statistics.mean(xs), "max": max(xs), "n": len(xs)}
    return out


def load_set(conn: sqlite3.Connection) -> tuple[list[Finding], dict[str, str], dict[str, dict[str, str]]]:
    """Working-set findings, frozen labels and the majority verdict of B and C for each finding."""
    findings = [Finding.model_validate_json(r["json"]) for r in conn.execute("SELECT json FROM findings ORDER BY rowid")]
    labels = {r["finding_id"]: r["label"] for r in conn.execute("SELECT finding_id, label FROM labels")}
    votes: dict = defaultdict(list)
    for r in conn.execute(
            "SELECT o.finding_id, o.verdict, o.valid, r.condition FROM outputs o JOIN runs r USING (run_id) WHERE r.is_pilot = 0"):
        votes[(r["condition"], r["finding_id"])].append(r["verdict"] if r["valid"] else None)
    verdicts: dict = defaultdict(dict)
    for (cond, fid), v in votes.items():
        verdicts[fid][cond] = metrics.majority(v)
    return findings, labels, dict(verdicts)
