"""Schema migrations for the dashboard's own SQLite files (scans, uploads, knowledge, evaluation, web users).

Migrations are plain numbered SQL files in `src/triage/migrations/<database>/NNNN_name.sql` (Module 10). Each
database records what was applied in a `schema_version` table (number, name, sha256 of the file, when) and,
for older code and tools, in SQLite's `PRAGMA user_version`. `migrate(conn, steps)` runs, in order, every
step above the recorded version, each in its own transaction, and records it.

Rules:
  * Never edit a file once it has been applied anywhere: add a new numbered file. A changed file is refused
    (its sha256 no longer matches what the database recorded).
  * A fresh database is created by the module's CREATE TABLE IF NOT EXISTS statements, so a step only changes
    databases that already exist; the statements are written to run on both.
  * The study register (data/register.db) is frozen and has no migrations.
  * No ORM: the SQL in the files is what runs.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).with_name("migrations")
_FILE = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")

VERSION_TABLE = """CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '')"""


@dataclass(frozen=True)
class Step:
    number: int
    name: str
    statements: tuple[str, ...]
    sha256: str


def split_sql(text: str) -> tuple[str, ...]:
    """Statements of a SQL file, in order. Comment-only and blank parts are dropped; a trigger body stays whole."""
    out, buf = [], ""
    for line in text.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            code = "\n".join(x for x in buf.splitlines() if not x.strip().startswith("--")).strip()
            if code:
                out.append(code.rstrip(";").strip())
            buf = ""
    rest = "\n".join(x for x in buf.splitlines() if not x.strip().startswith("--")).strip()
    if rest:
        raise ValueError(f"incomplete SQL statement at the end of the file: {rest[:80]!r}")
    return tuple(out)


def load(database: str, root: Path = ROOT) -> list[Step]:
    """The numbered steps for one database. Numbers must run 1, 2, 3 ... with no gap or duplicate."""
    d = root / database
    files = sorted(p for p in d.iterdir() if p.suffix == ".sql") if d.is_dir() else []
    steps = []
    for n, p in enumerate(files, 1):
        m = _FILE.match(p.name)
        if not m or int(m.group(1)) != n:
            raise ValueError(f"{p}: migration files must be named 0001_name.sql, 0002_name.sql, ... with no gaps")
        raw = p.read_bytes()
        steps.append(Step(n, m.group(2), split_sql(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()))
    if not steps:
        raise ValueError(f"no migrations found for {database!r} in {d}")
    return steps


def _as_steps(steps) -> list[Step]:
    """Accepts Step objects or plain lists of statements (older callers and tests)."""
    out = []
    for n, s in enumerate(steps, 1):
        if isinstance(s, Step):
            out.append(s)
        else:
            body = ";\n".join(s)
            out.append(Step(n, f"step_{n}", tuple(s), hashlib.sha256(body.encode()).hexdigest()))
    return out


def version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def applied(conn: sqlite3.Connection) -> list[sqlite3.Row | tuple]:
    conn.execute(VERSION_TABLE)
    return conn.execute("SELECT version, name, sha256, applied_at, note FROM schema_version ORDER BY version").fetchall()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def migrate(conn: sqlite3.Connection, steps) -> int:
    """Apply pending steps; returns the version reached. Step n takes the database to version n."""
    steps = _as_steps(steps)
    conn.execute(VERSION_TABLE)
    conn.commit()
    current = version(conn)
    rows = {r[0]: r for r in conn.execute("SELECT version, name, sha256 FROM schema_version")}
    if current > len(steps) or (rows and max(rows) > len(steps)):
        raise RuntimeError(f"database is at version {max([current, *rows])}, newer than this program knows "
                           f"({len(steps)}); update the program")
    # A database migrated before schema_version existed: record the steps its user_version says it has.
    missing = [s for s in steps[:current] if s.number not in rows]
    if missing:
        conn.executemany("INSERT INTO schema_version (version, name, sha256, applied_at, note) VALUES (?, ?, ?, ?, ?)",
                         [(s.number, s.name, s.sha256, _now(), f"applied before schema_version existed (user_version {current})")
                          for s in missing])
        conn.commit()
        rows.update({s.number: (s.number, s.name, s.sha256) for s in missing})
    for s in steps[:current]:
        if rows[s.number][2] != s.sha256:
            raise RuntimeError(f"migration {s.number} ({s.name}) was changed after it was applied; "
                               "never edit an applied migration, add a new numbered file instead")
    for s in steps[current:]:
        try:
            conn.execute("BEGIN")
            for stmt in s.statements:
                conn.execute(stmt)
            conn.execute("INSERT OR REPLACE INTO schema_version (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
                         (s.number, s.name, s.sha256, _now()))
            conn.execute(f"PRAGMA user_version = {int(s.number)}")
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            raise
    return len(steps)
