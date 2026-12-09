"""The evaluation database (data/evaluation.db), separate from the study register and the scans database.

Frozen parts cannot change: SQLite triggers refuse UPDATE and DELETE on gt_sets, gt_items and eval_results.
Metrics are never stored; they are computed from eval_results each time a page or report asks.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from triage import migrate

DEFAULT_DB = Path("data/evaluation.db")
SYSTEMS = ("burp", "zap", "framework", "framework_ai")
OUTCOMES = ("TP", "FP", "TN", "FN")

SCHEMA = """
CREATE TABLE IF NOT EXISTS gt_sets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, target TEXT NOT NULL, version TEXT NOT NULL,
  source TEXT NOT NULL, sha256 TEXT NOT NULL, frozen_at TEXT NOT NULL, item_count INTEGER NOT NULL,
  selection TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS gt_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT, set_id INTEGER NOT NULL REFERENCES gt_sets(id), item_key TEXT NOT NULL,
  category TEXT NOT NULL, cwe INTEGER, url TEXT NOT NULL, method TEXT NOT NULL, parameter TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '', inputs TEXT NOT NULL DEFAULT '[]',
  is_vulnerable INTEGER NOT NULL CHECK (is_vulnerable IN (0, 1)), UNIQUE (set_id, item_key)
);
CREATE TRIGGER IF NOT EXISTS gt_sets_frozen_u BEFORE UPDATE ON gt_sets BEGIN SELECT RAISE(ABORT, 'ground-truth sets are frozen'); END;
CREATE TRIGGER IF NOT EXISTS gt_sets_frozen_d BEFORE DELETE ON gt_sets BEGIN SELECT RAISE(ABORT, 'ground-truth sets are frozen'); END;
CREATE TRIGGER IF NOT EXISTS gt_items_frozen_u BEFORE UPDATE ON gt_items BEGIN SELECT RAISE(ABORT, 'ground-truth items are frozen'); END;
CREATE TRIGGER IF NOT EXISTS gt_items_frozen_d BEFORE DELETE ON gt_items BEGIN SELECT RAISE(ABORT, 'ground-truth items are frozen'); END;

CREATE TABLE IF NOT EXISTS eval_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT, spec TEXT NOT NULL, set_id INTEGER NOT NULL REFERENCES gt_sets(id),
  state TEXT NOT NULL CHECK (state IN ('running', 'done', 'failed')), started_at TEXT NOT NULL, finished_at TEXT,
  error TEXT, started_by TEXT NOT NULL, config TEXT NOT NULL, gt_sha256 TEXT NOT NULL, zap_version TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '', model_digest TEXT NOT NULL DEFAULT '', prompt_version TEXT NOT NULL DEFAULT '',
  kb_revision TEXT NOT NULL DEFAULT '', phase TEXT NOT NULL DEFAULT '', progress INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS eval_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, at TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS eval_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, job_id INTEGER NOT NULL, engine TEXT NOT NULL,
  rule_id TEXT NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL, mode TEXT NOT NULL, url TEXT NOT NULL,
  param TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, confidence TEXT NOT NULL,
  evidence_request TEXT NOT NULL DEFAULT '', evidence_response TEXT NOT NULL DEFAULT '',
  evidence_match TEXT NOT NULL DEFAULT '', remediation TEXT NOT NULL DEFAULT '', cwe TEXT NOT NULL DEFAULT '[]',
  http_method TEXT NOT NULL DEFAULT 'GET', tool_false_positive INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS eval_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL, match_key TEXT NOT NULL,
  model TEXT NOT NULL, prompt_version TEXT NOT NULL, kb_revision TEXT NOT NULL DEFAULT '', excluded_tags TEXT NOT NULL DEFAULT '',
  retrieved TEXT NOT NULL DEFAULT '[]', valid INTEGER NOT NULL, output_json TEXT, checker_json TEXT,
  ai_level TEXT NOT NULL CHECK (ai_level IN ('Likely','Potential','False Positive','Needs Manual Verification')),
  flags TEXT NOT NULL DEFAULT '[]', latency_s REAL, raw TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS eval_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL REFERENCES eval_groups(id),
  set_id INTEGER NOT NULL REFERENCES gt_sets(id),
  system TEXT NOT NULL CHECK (system IN ('burp', 'zap', 'framework', 'framework_ai')),
  config TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '{}',
  UNIQUE (group_id, system)
);
CREATE TABLE IF NOT EXISTS eval_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL REFERENCES eval_runs(id), gt_item_id INTEGER,
  category TEXT NOT NULL, outcome TEXT NOT NULL CHECK (outcome IN ('TP', 'FP', 'TN', 'FN')),
  matched_finding_id INTEGER, note TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS eval_results_frozen_u BEFORE UPDATE ON eval_results BEGIN SELECT RAISE(ABORT, 'outcomes are frozen'); END;
CREATE TRIGGER IF NOT EXISTS eval_results_frozen_d BEFORE DELETE ON eval_results BEGIN SELECT RAISE(ABORT, 'outcomes are frozen'); END;
CREATE INDEX IF NOT EXISTS idx_eval_results_run ON eval_results (run_id);
CREATE INDEX IF NOT EXISTS idx_eval_findings_group ON eval_findings (group_id);
"""

MIGRATIONS = migrate.load("evaluation")      # src/triage/migrations/evaluation/NNNN_*.sql (Module 10)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    migrate.migrate(conn, MIGRATIONS)
    return conn


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def recover(conn: sqlite3.Connection) -> int:
    """A group left 'running' by a process that no longer exists can never finish: mark it failed (its outcomes,
    if any, stay). A group whose process is still alive (for example a run started from the command line while
    the dashboard restarts) is left alone."""
    n = 0
    for r in conn.execute("SELECT id, runner_pid FROM eval_groups WHERE state = 'running'").fetchall():
        if r["runner_pid"] is not None and not _alive(r["runner_pid"]):
            conn.execute("UPDATE eval_groups SET state='failed', error='interrupted: the process running it stopped',"
                         " finished_at=? WHERE id = ?", (now(), r["id"]))
            n += 1
    conn.commit()
    return n


def log(conn: sqlite3.Connection, group_id: int, message: str) -> None:
    conn.execute("INSERT INTO eval_log (group_id, at, message) VALUES (?, ?, ?)", (group_id, now(), message[:2000]))
    conn.commit()
