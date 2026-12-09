"""Uploaded reports, stored apart from the study register (data/uploads.db, files in data/uploads/).

Nothing here touches the frozen labels or the working set. An upload is parsed, kept with its SHA-256,
who sent it and when, and its findings are available to the dashboard pages that compare and summarise.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from triage import migrate
from triage.parsers import upload as parse
from triage.schema import Finding

DEFAULT_DB = "data/uploads.db"
SCHEMA = """
CREATE TABLE IF NOT EXISTS uploads (
  id INTEGER PRIMARY KEY AUTOINCREMENT, uploaded_at TEXT NOT NULL, username TEXT NOT NULL, filename TEXT NOT NULL,
  sha256 TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL, n_findings INTEGER NOT NULL, path TEXT NOT NULL,
  findings_json TEXT NOT NULL
);
"""


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p, timeout=10)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    migrate.migrate(c, MIGRATIONS)
    return c


MIGRATIONS = migrate.load("uploads")      # src/triage/migrations/uploads/NNNN_*.sql (Module 10)


def engine_for(kind: str) -> str:
    return "zap-import" if kind.startswith("zap") else "burp-import"


def safe_name(name: str) -> str:
    base = os.path.basename((name or "report").replace("\\", "/"))
    return "".join(ch if ch.isalnum() or ch in "._- " else "_" for ch in base)[:80] or "report"


MAX_PER_USER = 50


class QuotaError(ValueError):
    pass


def add(conn: sqlite3.Connection, username: str, filename: str, data: bytes, files_dir: str | Path, quota: int | None = None) -> int:
    if quota is not None and conn.execute("SELECT COUNT(*) FROM uploads WHERE username = ?", (username,)).fetchone()[0] >= quota:
        raise QuotaError(f"you already have {quota} uploads; delete some first")
    kind, findings = parse.parse_upload(data)
    sha = hashlib.sha256(data).hexdigest()
    d = Path(files_dir)
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{sha}.report"
    if not path.exists():
        path.write_bytes(data)
        os.chmod(path, 0o600)
    cur = conn.execute(
        "INSERT INTO uploads (uploaded_at, username, filename, sha256, kind, size, n_findings, path, findings_json, engine) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(timespec="seconds"), username, safe_name(filename), sha, kind, len(data),
         len(findings), str(path), json.dumps([f.model_dump(mode="json") for f in findings]), engine_for(kind)))
    conn.commit()
    return cur.lastrowid


def listing(conn: sqlite3.Connection, owner: str | None = None) -> list[sqlite3.Row]:
    """All uploads, or only those of `owner` (non-admin users)."""
    sql = "SELECT id, uploaded_at, username, filename, sha256, kind, size, n_findings, engine FROM uploads"
    if owner is None:
        return conn.execute(sql + " ORDER BY id DESC").fetchall()
    return conn.execute(sql + " WHERE username = ? ORDER BY id DESC", (owner,)).fetchall()


def get(conn: sqlite3.Connection, uid: int, owner: str | None = None):
    """One upload; with `owner`, only if it belongs to that user (otherwise None, as if it did not exist)."""
    row = conn.execute("SELECT * FROM uploads WHERE id = ?", (uid,)).fetchone()
    return row if row is not None and (owner is None or row["username"] == owner) else None


def delete(conn: sqlite3.Connection, uid: int) -> bool:
    row = conn.execute("SELECT sha256, path FROM uploads WHERE id = ?", (uid,)).fetchone()
    if row is None:
        return False
    conn.execute("DELETE FROM uploads WHERE id = ?", (uid,))
    conn.commit()
    if not conn.execute("SELECT 1 FROM uploads WHERE sha256 = ?", (row["sha256"],)).fetchone():
        Path(row["path"]).unlink(missing_ok=True)
    return True


def rename_owner(conn: sqlite3.Connection, old: str, new: str) -> None:
    conn.execute("UPDATE uploads SET username = ? WHERE username = ?", (new, old))
    conn.commit()


def findings_of(row) -> list[Finding]:
    return [Finding.model_validate(x) for x in json.loads(row["findings_json"])]


def unified(row) -> list:
    """The upload's findings in the unified scan format (engine zap-import or burp-import)."""
    from triage import scanfindings
    return [scanfindings.from_finding(f, row["engine"] or engine_for(row["kind"])) for f in findings_of(row)]
