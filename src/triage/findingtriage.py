"""AI analysis, verification and the final class of scan findings (plan Module 5).

Three layers are stored apart, in scans.db, and never mixed:

  scanner evidence     scan_findings (written by the scan; never changed here)
  AI interpretation    finding_analyses: one row per model answer (condition D, prompt v2.0). The ai_level
                       column has a CHECK constraint that refuses "Confirmed", so no code path can store it.
  verification         finding_verifications: a deterministic verifier's result or a person's verdict, with
                       who and when.

The final class is never stored: `levels.decide` computes it from the three layers each time.
Nothing here touches the study register, the labels or the B/C results.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from triage import analysis, injection, levels, scancats, verify
from triage.compare import endpoint
from triage.schema import Finding, SourceTool, excerpt_around, number_evidence

SCHEMA_ANALYSES = """
CREATE TABLE IF NOT EXISTS finding_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL, job_id INTEGER NOT NULL,
  model TEXT NOT NULL, prompt_version TEXT NOT NULL, kb_revision TEXT NOT NULL DEFAULT '', excluded_tags TEXT NOT NULL DEFAULT '',
  retrieved TEXT NOT NULL DEFAULT '[]', valid INTEGER NOT NULL, output_json TEXT, checker_json TEXT,
  ai_level TEXT NOT NULL CHECK (ai_level IN ('Likely','Potential','False Positive','Needs Manual Verification')),
  flags TEXT NOT NULL DEFAULT '[]', latency_s REAL, raw TEXT NOT NULL DEFAULT '', requested_by TEXT NOT NULL, created_at TEXT NOT NULL
)"""

SCHEMA_VERIFICATIONS = """
CREATE TABLE IF NOT EXISTS finding_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL, job_id INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('verifier','manual')),
  result TEXT NOT NULL CHECK ((kind = 'verifier' AND result IN ('reproduced','absent','inconclusive'))
                              OR (kind = 'manual' AND result IN ('genuine','false_positive'))),
  detail TEXT NOT NULL, by_user TEXT NOT NULL, at TEXT NOT NULL
)"""

SCHEMA_BATCHES = """
CREATE TABLE IF NOT EXISTS analysis_batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, username TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued','running','done','failed')),
  finding_ids TEXT NOT NULL, total INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0, error TEXT,
  model TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, finished_at TEXT
)"""

MIGRATION = [SCHEMA_ANALYSES, SCHEMA_VERIFICATIONS, SCHEMA_BATCHES,
             "CREATE INDEX IF NOT EXISTS idx_fa_finding ON finding_analyses (finding_id, id)",
             "CREATE INDEX IF NOT EXISTS idx_fv_finding ON finding_verifications (finding_id, id)"]

BATCH_MAX = 25          # findings analysed per batch
MANUAL_NOTE_MIN = 10    # a person must say what they checked


class Refused(ValueError):
    """The request breaks a rule; the message is safe to show."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---- scanner layer -> study-style Finding ----------------------------------------------------------


def category_mode(key: str) -> str:
    c = scancats.load().get(key)
    return c.mode if c else ""


def to_finding(r) -> Finding:
    """A scan_findings row as a Finding with evidence E1..En (request, response excerpt, matched text)."""
    match = r["evidence_match"] or ""
    ev = number_evidence([("request", r["evidence_request"] or ""),
                          ("response_excerpt", excerpt_around(r["evidence_response"] or "", match)),
                          ("matched_text", match)])
    cwe = json.loads(r["cwe"] or "[]")
    return Finding(id=f"scan-{r['id']}", source=SourceTool.BURP if r["engine"] == "burp-import" else SourceTool.ZAP,
                   name=r["name"], url=r["url"], parameter=r["param"] or "", cwe=cwe[0] if cwe else None,
                   scanner_risk=r["severity"], scanner_confidence=r["confidence"] or None,
                   plugin_id=r["rule_id"] if r["engine"] == "zap" else None, evidence=ev,
                   description=(r["remediation"] and f"Scanner's fix advice: {r['remediation']}") or "")


def reported_by(r) -> str:
    return {"zap": f"OWASP ZAP rule {r['rule_id']}", "builtin": f"built-in check {r['rule_id']}"}.get(
        r["engine"], f"{r['engine']} {r['rule_id']}")


# ---- AI layer -------------------------------------------------------------------------------------


def store_analysis(conn: sqlite3.Connection, r, res: dict, model: str, kb_revision: str, excluded: str, user: str) -> int:
    cur = conn.execute(
        "INSERT INTO finding_analyses (finding_id, job_id, model, prompt_version, kb_revision, excluded_tags, retrieved, valid,"
        " output_json, checker_json, ai_level, flags, latency_s, raw, requested_by, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (r["id"], r["job_id"], model, analysis.PROMPT_VERSION, kb_revision, excluded, json.dumps(res["retrieved"]),
         res["valid"], json.dumps(res["output"]) if res["output"] else None,
         json.dumps(res["checker"]) if res["checker"] else None, res["classification"], json.dumps(res["flags"]),
         res["latency_s"], res["raw"], user, _now()))
    conn.commit()
    return int(cur.lastrowid)


def latest_analyses(conn: sqlite3.Connection, job_id: int) -> dict[int, sqlite3.Row]:
    out: dict[int, sqlite3.Row] = {}
    for a in conn.execute("SELECT * FROM finding_analyses WHERE job_id = ? ORDER BY id", (job_id,)):
        out[a["finding_id"]] = a
    return out


def verifications(conn: sqlite3.Connection, job_id: int) -> dict[int, list[sqlite3.Row]]:
    out: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for v in conn.execute("SELECT * FROM finding_verifications WHERE job_id = ? ORDER BY id", (job_id,)):
        out[v["finding_id"]].append(v)
    return out


# ---- verification layer ---------------------------------------------------------------------------


def add_manual(conn: sqlite3.Connection, r, result: str, note: str, user: str) -> int:
    note = " ".join((note or "").split())[:1000]
    if result not in levels.MANUAL_RESULTS:
        raise Refused("choose genuine or false positive")
    if len(note) < MANUAL_NOTE_MIN:
        raise Refused(f"say what you checked (at least {MANUAL_NOTE_MIN} characters)")
    cur = conn.execute("INSERT INTO finding_verifications (finding_id, job_id, kind, result, detail, by_user, at) "
                       "VALUES (?, ?, 'manual', ?, ?, ?, ?)", (r["id"], r["job_id"], result, note, user, _now()))
    conn.commit()
    return int(cur.lastrowid)


def add_verifier(conn: sqlite3.Connection, r, result, user: str) -> int:
    cur = conn.execute("INSERT INTO finding_verifications (finding_id, job_id, kind, result, detail, by_user, at) "
                       "VALUES (?, ?, 'verifier', ?, ?, ?, ?)", (r["id"], r["job_id"], result.result, result.detail[:1000],
                                                                 user, _now()))
    conn.commit()
    return int(cur.lastrowid)


# ---- all layers together --------------------------------------------------------------------------


def hints(rows) -> dict[int, list[str]]:
    """Duplicate and related-finding hints (plan Module 5). Hints only: they never merge or change a class."""
    by_key: dict[tuple, list] = defaultdict(list)
    by_param: dict[str, set] = defaultdict(set)
    by_rule: dict[tuple, set] = defaultdict(set)
    for r in rows:
        ep = endpoint(r["url"])
        by_key[(r["engine"], r["rule_id"], ep, r["param"] or "")].append(r["id"])
        if r["param"]:
            by_param[r["param"]].add(ep)
        by_rule[(r["engine"], r["rule_id"])].add(ep)
    out: dict[int, list[str]] = defaultdict(list)
    for r in rows:
        ep = endpoint(r["url"])
        same = [i for i in by_key[(r["engine"], r["rule_id"], ep, r["param"] or "")] if i != r["id"]]
        if same:
            out[r["id"]].append(f"possible duplicate: the same rule on the same endpoint as finding(s) {', '.join(map(str, same[:5]))}")
        if r["param"] and len(by_param[r["param"]]) > 1:
            others = sorted(by_param[r["param"]] - {ep})
            out[r["id"]].append(f"parameter '{r['param']}' is also reported on {len(others)} other endpoint(s): "
                                + ", ".join(others[:4]) + (" ..." if len(others) > 4 else ""))
        n_ep = len(by_rule[(r["engine"], r["rule_id"])])
        if n_ep > 2:
            out[r["id"]].append(f"the same rule is reported on {n_ep} endpoints: probably one site-wide cause")
    return out


def layered(conn: sqlite3.Connection, rows) -> list[dict]:
    """Every finding of a job with its three layers and the final class."""
    if not rows:
        return []
    job_id = rows[0]["job_id"]
    ais, vers, hs = latest_analyses(conn, job_id), verifications(conn, job_id), hints(rows)
    out = []
    for r in rows:
        a = ais.get(r["id"])
        vs = [dict(v) for v in vers.get(r["id"], [])]
        mode = category_mode(r["category"])
        dec = levels.decide(a["ai_level"] if a else None, vs, mode)
        d = dict(r)
        for k in ("cwe", "owasp_top10", "wstg", "cve"):
            d[k] = json.loads(d[k])
        d["method"] = f"{d['engine']}:{d['rule_id']}"
        d.update(ai=_ai_view(a), verifications=vs, decision=dec, hints=hs.get(r["id"], []), category_mode=mode,
                 verifier=verify.check_for(r["engine"], r["rule_id"], r["name"]),
                 injection=[h.__dict__ for h in injection.scan_finding(r)])
        out.append(d)
    return out


def _ai_view(a) -> dict | None:
    if a is None:
        return None
    return {"id": a["id"], "model": a["model"], "prompt_version": a["prompt_version"], "kb_revision": a["kb_revision"],
            "excluded_tags": a["excluded_tags"], "retrieved": json.loads(a["retrieved"] or "[]"), "valid": bool(a["valid"]),
            "output": json.loads(a["output_json"]) if a["output_json"] else None,
            "checker": json.loads(a["checker_json"]) if a["checker_json"] else None, "level": a["ai_level"],
            "flags": json.loads(a["flags"] or "[]"), "latency_s": a["latency_s"], "by": a["requested_by"], "at": a["created_at"]}


# ---- batches ---------------------------------------------------------------------------------------

_SEV = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def pick(rows, analysed: set[int], limit: int = BATCH_MAX) -> list[int]:
    """One finding per rule (highest severity first), skipping findings already analysed."""
    seen, out = set(), []
    for r in sorted(rows, key=lambda r: (_SEV.get(r["severity"], 9), r["id"])):
        key = (r["engine"], r["rule_id"])
        if key in seen or r["id"] in analysed:
            continue
        seen.add(key)
        out.append(r["id"])
        if len(out) >= limit:
            break
    return out


def active_batch(conn: sqlite3.Connection):
    return conn.execute("SELECT * FROM analysis_batches WHERE state IN ('queued','running') ORDER BY id LIMIT 1").fetchone()


def batches(conn: sqlite3.Connection, job_id: int) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM analysis_batches WHERE job_id = ? ORDER BY id DESC LIMIT 10", (job_id,)).fetchall()


def create_batch(conn: sqlite3.Connection, job_id: int, user: str, finding_ids: list[int], model: str) -> int:
    if not finding_ids:
        raise Refused("nothing to analyse: every finding picked has an analysis already")
    if active_batch(conn) is not None:
        raise Refused("another AI analysis is running; wait for it to finish")
    cur = conn.execute("INSERT INTO analysis_batches (job_id, username, state, finding_ids, total, model, created_at) "
                       "VALUES (?, ?, 'queued', ?, ?, ?, ?)", (job_id, user, json.dumps(finding_ids[:BATCH_MAX]),
                                                               len(finding_ids[:BATCH_MAX]), model, _now()))
    conn.commit()
    return int(cur.lastrowid)


def recover(conn: sqlite3.Connection) -> int:
    cur = conn.execute("UPDATE analysis_batches SET state='failed', error='interrupted: the dashboard restarted', finished_at=? "
                       "WHERE state IN ('queued','running')", (_now(),))
    conn.commit()
    return cur.rowcount


def run_batch(scans_db: str | Path, kb_db: str | Path, client, model: str, batch_id: int,
              connect_scans: Callable, k: int = 3, seed: int = 1000) -> None:
    """Analyse the findings of one batch. Runs in a worker thread with its own connections."""
    from triage import kb

    conn = connect_scans(scans_db)
    b = conn.execute("SELECT * FROM analysis_batches WHERE id = ?", (batch_id,)).fetchone()
    kbc = None
    try:
        conn.execute("UPDATE analysis_batches SET state='running' WHERE id = ?", (batch_id,))
        conn.commit()
        if not Path(kb_db).is_file():
            raise kb.KBError("the knowledge base does not exist; build it first")
        kbc = kb.connect(kb_db)
        revision, excluded = kb.content_revision(kbc), kb.tags_label(kb.DEFAULT_EXCLUDE_TAGS)
        for n, fid in enumerate(json.loads(b["finding_ids"]), 1):
            r = conn.execute("SELECT * FROM scan_findings WHERE id = ? AND job_id = ?", (fid, b["job_id"])).fetchone()
            if r is not None:
                f = to_finding(r)
                hits = kb.retrieve_for_finding(kbc, f, k, exclude_tags=kb.DEFAULT_EXCLUDE_TAGS)
                res = analysis.analyse_one(client, model, f, hits, category_mode=category_mode(r["category"]),
                                           reported_by=reported_by(r), seed=seed)
                store_analysis(conn, r, res, model, revision, excluded, b["username"])
            conn.execute("UPDATE analysis_batches SET done = ? WHERE id = ?", (n, batch_id))
            conn.commit()
        conn.execute("UPDATE analysis_batches SET state='done', finished_at=? WHERE id = ?", (_now(), batch_id))
    except Exception as exc:  # noqa: BLE001 - the batch records the failure; the dashboard keeps running
        conn.execute("UPDATE analysis_batches SET state='failed', error=?, finished_at=? WHERE id = ?",
                     (f"{type(exc).__name__}: {str(exc)[:300]}", _now(), batch_id))
    finally:
        conn.commit()
        if kbc is not None:
            kbc.close()
        conn.close()


class Analyser:
    """One background thread per batch; create_batch already refuses a second active batch."""

    def __init__(self, scans_db, kb_db, client_factory: Callable, model: str, connect_scans: Callable):
        self.scans_db, self.kb_db, self.client_factory, self.model = scans_db, kb_db, client_factory, model
        self.connect_scans = connect_scans
        self.threads: list[threading.Thread] = []

    def start(self, batch_id: int) -> threading.Thread:
        t = threading.Thread(target=run_batch, args=(self.scans_db, self.kb_db, self.client_factory(), self.model, batch_id,
                                                     self.connect_scans), daemon=True, name=f"analysis-{batch_id}")
        self.threads.append(t)
        t.start()
        return t
