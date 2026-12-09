"""SQLite finding register (FR3, FR4, FR7, FR8).

One file, data/register.db, holds everything the evaluation needs:

raw_findings        every imported finding, before de-duplication
findings            the de-duplicated working set (built by `triage build-set`)
verification_items  Burp items linked to a finding: labelling evidence, never shown to the model
labels              the frozen ground truth, with the sha256 of the CSV it came from
runs                one row per model x condition x repeat, with everything FR7 asks to log
outputs             one row per run x finding: raw text, parsed JSON, checker result, latency
blind_key           which blind id is which output (do not open while scoring)
manual_scores       your blind scores, round 1 and the round-2 re-score for kappa
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from triage.schema import Finding

DEFAULT_DB = "data/register.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_findings (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, json TEXT NOT NULL,
    imported_from TEXT, imported_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verification_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL, url TEXT, method TEXT,
    request TEXT, response TEXT, status TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS labels (
    finding_id TEXT PRIMARY KEY, label TEXT NOT NULL, wstg_test TEXT, notes TEXT,
    labelled_at TEXT, labels_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, model TEXT NOT NULL, model_digest TEXT, prompt_version TEXT NOT NULL,
    condition TEXT NOT NULL, repeat INTEGER NOT NULL, temperature REAL NOT NULL, seed INTEGER,
    num_ctx INTEGER, labels_sha256 TEXT, is_pilot INTEGER NOT NULL DEFAULT 0,
    started_at TEXT, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS outputs (
    run_id TEXT NOT NULL, finding_id TEXT NOT NULL, raw TEXT, parsed_json TEXT,
    valid INTEGER NOT NULL, attempts INTEGER NOT NULL, latency_s REAL,
    prompt_tokens INTEGER, output_tokens INTEGER, verdict TEXT, checker_json TEXT, error TEXT,
    PRIMARY KEY (run_id, finding_id)
);
CREATE TABLE IF NOT EXISTS blind_key (
    blind_id TEXT PRIMARY KEY, round INTEGER NOT NULL, run_id TEXT NOT NULL,
    finding_id TEXT NOT NULL, condition TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS manual_scores (
    blind_id TEXT PRIMARY KEY, round INTEGER NOT NULL, correctness INTEGER,
    evidence_support INTEGER, remediation INTEGER, claims_total INTEGER,
    claims_unsupported INTEGER, error_types TEXT, scored_at TEXT
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


# ---- findings ----------------------------------------------------------------


def add_raw_findings(conn: sqlite3.Connection, findings: list[Finding], source_file: str) -> int:
    """Insert findings; re-importing the same report replaces rows, never duplicates them."""
    conn.executemany(
        "INSERT OR REPLACE INTO raw_findings VALUES (?, ?, ?, ?, ?)",
        [(f.id, f.source.value, f.model_dump_json(), source_file, now()) for f in findings],
    )
    conn.commit()
    return len(findings)


def raw_findings(conn: sqlite3.Connection) -> list[Finding]:
    rows = conn.execute("SELECT json FROM raw_findings ORDER BY rowid").fetchall()
    return [Finding.model_validate_json(r["json"]) for r in rows]


def replace_working_set(conn: sqlite3.Connection, findings: list[Finding]) -> None:
    if conn.execute("SELECT COUNT(*) FROM labels").fetchone()[0]:
        raise RuntimeError("labels are frozen; rebuilding the working set would change the dataset")
    conn.execute("DELETE FROM findings")
    conn.executemany(
        "INSERT INTO findings VALUES (?, ?, ?)",
        [(f.id, f.source.value, f.model_dump_json()) for f in findings],
    )
    conn.commit()


def findings(conn: sqlite3.Connection, ids: list[str] | None = None) -> list[Finding]:
    rows = conn.execute("SELECT id, json FROM findings ORDER BY rowid").fetchall()
    out = [Finding.model_validate_json(r["json"]) for r in rows]
    if ids is not None:
        wanted = set(ids)
        out = [f for f in out if f.id in wanted]
    return out


def add_verification_items(conn: sqlite3.Connection, items) -> int:
    conn.executemany(
        "INSERT INTO verification_items (finding_id, url, method, request, response, status, note)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(v.finding_id, v.url, v.method, v.request, v.response, v.status, v.note) for v in items],
    )
    conn.commit()
    return len(items)


# ---- labels ------------------------------------------------------------------


def store_labels(conn: sqlite3.Connection, rows: list[dict], sha256: str) -> None:
    conn.execute("DELETE FROM labels")
    conn.executemany(
        "INSERT INTO labels VALUES (?, ?, ?, ?, ?, ?)",
        [(r["finding_id"], r["label"], r.get("wstg_test"), r.get("notes"), r.get("labelled_at"), sha256)
         for r in rows],
    )
    conn.commit()


def labels(conn: sqlite3.Connection) -> dict[str, str]:
    return {r["finding_id"]: r["label"] for r in conn.execute("SELECT finding_id, label FROM labels")}


def labels_sha256(conn: sqlite3.Connection) -> str | None:
    row = conn.execute("SELECT DISTINCT labels_sha256 FROM labels").fetchone()
    return row[0] if row else None


# ---- runs and outputs ----------------------------------------------------------


def start_run(conn: sqlite3.Connection, **fields) -> None:
    fields.setdefault("started_at", now())
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    conn.execute(f"INSERT OR IGNORE INTO runs ({cols}) VALUES ({marks})", list(fields.values()))
    conn.commit()


def finish_run(conn: sqlite3.Connection, run_id: str) -> None:
    conn.execute("UPDATE runs SET finished_at = ? WHERE run_id = ?", (now(), run_id))
    conn.commit()


def done_finding_ids(conn: sqlite3.Connection, run_id: str) -> set[str]:
    return {r[0] for r in conn.execute("SELECT finding_id FROM outputs WHERE run_id = ?", (run_id,))}


def store_output(conn: sqlite3.Connection, **fields) -> None:
    for key in ("parsed_json", "checker_json"):
        if isinstance(fields.get(key), (dict, list)):
            fields[key] = json.dumps(fields[key])
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    conn.execute(f"INSERT OR REPLACE INTO outputs ({cols}) VALUES ({marks})", list(fields.values()))
    conn.commit()


def outputs(conn: sqlite3.Connection, model: str | None = None, pilot: bool = False) -> list[sqlite3.Row]:
    """Outputs joined with their run. Pilot runs are left out unless pilot=True."""
    sql = ("SELECT o.*, r.model, r.condition, r.repeat, r.prompt_version FROM outputs o "
           "JOIN runs r USING (run_id) WHERE r.is_pilot = ?")
    params: tuple = (1 if pilot else 0,)
    if model:
        sql += " AND r.model = ?"
        params += (model,)
    return conn.execute(sql + " ORDER BY r.condition, o.finding_id, r.repeat", params).fetchall()


def models(conn: sqlite3.Connection) -> list[str]:
    return [r[0] for r in conn.execute("SELECT DISTINCT model FROM runs WHERE is_pilot = 0 ORDER BY model")]
