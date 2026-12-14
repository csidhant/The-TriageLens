"""Scan history (Module 9): server-side search, filters and pagination, and the previous scan of a target.

Every query is built here with bound parameters, and the owner restriction is always ANDed in first: a
filter can narrow what a user sees but never widen it. Input comes from the query string, so `parse`
checks every value and drops what is not valid (the page says which ones it ignored).
"""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import date, timedelta

from triage import normalise

STATES = ("queued", "running", "stopping", "stopped", "done", "failed")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
ENGINES = ("zap", "builtin")
PER_PAGE = 25
MAX_PAGE = 10000
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass
class Filters:
    q: str = ""             # free text: scan number, target, profile, user or error text
    state: str = ""
    severity: str = ""      # scans with at least one finding of this severity (common scale)
    engine: str = ""        # scans with at least one finding from this engine
    target: str = ""        # target origin contains
    user: str = ""          # exact user name (admins only)
    date_from: str = ""     # YYYY-MM-DD, by the day the scan was created (UTC)
    date_to: str = ""
    ignored: list[str] = field(default_factory=list)

    def args(self) -> dict[str, str]:
        """The active filters as query-string arguments (for pagination links)."""
        return {k: v for k, v in (("q", self.q), ("state", self.state), ("severity", self.severity),
                                  ("engine", self.engine), ("target", self.target), ("user", self.user),
                                  ("from", self.date_from), ("to", self.date_to)) if v}

    def active(self) -> bool:
        return bool(self.args())


def _day(raw: str) -> str:
    if not _DATE.match(raw):
        raise ValueError
    return date.fromisoformat(raw).isoformat()


def parse(args, is_admin: bool) -> Filters:
    """Filters from a query string. Invalid values are dropped and named in `ignored`."""
    f = Filters()

    def get(name, limit):
        return (args.get(name, "") or "").strip()[:limit]

    f.q, f.target = get("q", 100), get("target", 100)
    for name, allowed in (("state", STATES), ("severity", SEVERITIES), ("engine", ENGINES)):
        v = get(name, 20)
        if v in allowed:
            setattr(f, name, v)
        elif v:
            f.ignored.append(name)
    user = get("user", 40)
    if user and is_admin:
        f.user = user
    elif user:
        f.ignored.append("user")
    for name, attr in (("from", "date_from"), ("to", "date_to")):
        v = get(name, 10)
        try:
            setattr(f, attr, _day(v) if v else "")
        except ValueError:
            f.ignored.append(name)
    if f.date_from and f.date_to and f.date_from > f.date_to:
        f.ignored.append("to")
        f.date_to = ""
    return f


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _where(owner: str | None, f: Filters) -> tuple[str, list]:
    where, args = [], []
    if owner is not None:                       # always first, and never optional for non-admins
        where.append("j.username = ?")
        args.append(owner)
    if f.user:
        where.append("j.username = ?")
        args.append(f.user)
    if f.state:
        where.append("j.state = ?")
        args.append(f.state)
    if f.target:
        where.append("j.origin LIKE ? ESCAPE '\\'")
        args.append(_like(f.target))
    if f.q:
        parts = ["j.origin LIKE ? ESCAPE '\\'", "j.profile LIKE ? ESCAPE '\\'", "j.username LIKE ? ESCAPE '\\'",
                 "COALESCE(j.error, '') LIKE ? ESCAPE '\\'"]
        args += [_like(f.q)] * 4
        num = f.q.lstrip("#")
        if num.isdigit() and len(num) <= 9:
            parts.append("j.id = ?")
            args.append(int(num))
        where.append("(" + " OR ".join(parts) + ")")
    if f.date_from:
        where.append("j.created_at >= ?")
        args.append(f.date_from)
    if f.date_to:
        where.append("j.created_at < ?")
        args.append((date.fromisoformat(f.date_to) + timedelta(days=1)).isoformat())
    if f.engine:
        where.append("EXISTS (SELECT 1 FROM scan_findings s WHERE s.job_id = j.id AND s.engine = ?)")
        args.append(f.engine)
    if f.severity:
        # Older scans stored the tool's own word (e.g. "Informational"), so match every spelling of the level.
        raw = sorted(k for k, v in normalise._SEV.items() if v == f.severity)
        where.append("EXISTS (SELECT 1 FROM scan_findings s WHERE s.job_id = j.id AND LOWER(TRIM(s.severity)) IN ("
                     + ", ".join("?" * len(raw)) + "))")
        args += raw
    return (" WHERE " + " AND ".join(where)) if where else "", args


def search(conn: sqlite3.Connection, owner: str | None, f: Filters, page: int = 1,
           per_page: int = PER_PAGE) -> tuple[list[sqlite3.Row], int, int]:
    """(rows of this page, total matching, page actually shown). `owner` None means all users (admins)."""
    where, args = _where(owner, f)
    total = conn.execute("SELECT COUNT(*) FROM scan_jobs j" + where, args).fetchone()[0]
    pages = max(1, -(-total // per_page))
    page = min(max(1, page), pages, MAX_PAGE)
    rows = conn.execute("SELECT j.* FROM scan_jobs j" + where + " ORDER BY j.id DESC LIMIT ? OFFSET ?",
                        (*args, per_page, (page - 1) * per_page)).fetchall()
    return rows, total, page


def page_of(args) -> int:
    raw = (args.get("page", "") or "").strip()
    return int(raw) if raw.isdigit() and len(raw) <= 5 else 1


def previous(conn: sqlite3.Connection, job, owner: str | None):
    """The latest earlier scan of the same target with a stored result, visible to `owner` (None: any user)."""
    sql = ("SELECT * FROM scan_jobs WHERE origin = ? AND id < ? AND report_path IS NOT NULL"
           + (" AND username = ?" if owner is not None else "") + " ORDER BY id DESC LIMIT 1")
    args = [job["origin"], job["id"]] + ([owner] if owner is not None else [])
    return conn.execute(sql, args).fetchone()


def severity_of(job) -> dict[str, int]:
    """Findings per severity of one stored scan, on the common scale (older scans stored the tool's words)."""
    sev = {s: 0 for s in SEVERITIES}
    for k, v in json.loads(job["risk_json"] or "{}").items():
        sev[normalise.severity(k) or "Info"] += int(v)
    return sev


def latest_by_target(conn: sqlite3.Connection, owner: str | None) -> dict[str, dict]:
    """The newest scan with a result for each target address, and how many scans it has had. `owner` None: all users."""
    sql = ("SELECT * FROM scan_jobs WHERE report_path IS NOT NULL" + (" AND username = ?" if owner is not None else "")
           + " ORDER BY id DESC")
    out: dict[str, dict] = {}
    for r in conn.execute(sql, [owner] if owner is not None else []):
        if r["origin"] in out:
            out[r["origin"]]["scans"] += 1
        else:
            out[r["origin"]] = {"id": r["id"], "origin": r["origin"], "created_at": r["created_at"], "profile": r["profile"],
                                "total": r["alerts"], "severity": severity_of(r), "scans": 1}
    return out


def trend(conn: sqlite3.Connection, origin: str, owner: str | None, limit: int = 12) -> list[dict]:
    """Finished scans of one target, oldest first, with findings per severity (for the trend chart)."""
    sql = ("SELECT id, created_at, profile, alerts, risk_json FROM scan_jobs WHERE origin = ? AND report_path IS NOT NULL"
           + (" AND username = ?" if owner is not None else "") + " ORDER BY id DESC LIMIT ?")
    rows = conn.execute(sql, [origin] + ([owner] if owner is not None else []) + [limit]).fetchall()
    return [{"id": r["id"], "day": r["created_at"][:10], "profile": r["profile"], "total": r["alerts"],
             "severity": severity_of(r)} for r in reversed(rows)]
