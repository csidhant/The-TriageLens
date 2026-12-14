"""Scan jobs started from the dashboard: queue rules, runner, progress, stop and history.

Scans are stored in their own database (data/scans.db) and report files (data/scans/). They never touch
the evaluation register or the frozen labels. To use a finished scan in the study, import its report
with `triage import-zap data/scans/scan-N.json` like any other ZAP report.

Controls (all enforced here, not in the page):
  * target on the lab allowlist, resolving only to loopback/private addresses, address set pinned (scanguard)
  * ZAP API on loopback only (zapapi)
  * one running scan at a time, a per-user hourly limit and a cool-down after each scan
  * low thread counts, a time limit per phase, a stop button that is checked every poll
  * results are filtered to the target origin before they are saved
  * every start, stop, refusal and finish is written to the dashboard audit log by the caller
  * profiles and categories come from scancats (categories.yaml); engines from triage.engines
  * targets: lab origins are approved automatically; others stay pending and cannot be approved
    while out of scope. Viewers may start passive scans of their own approved targets only.
  * scope: the lab allowlist plus the authorised scope an administrator records (who authorised it and
    why); public internet addresses only when the administrator marked the entry as public
  * logins (scanauth): secret part encrypted, deleted when the job ends, never logged
  * schedules: repeat scans of an approved target, created through the same checks as a manual scan
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import re

from triage import findingtriage, migrate, scanadvisor, scanauth, scancats, scanfindings, scanguard, sysinfo, techdetect
from triage.safety import SafetyError

DEFAULT_DB = "data/scans.db"
USER_PROFILES = ("quick",)           # profiles a non-admin user may start (no attack requests)
FEW_PAGES = 3                        # at or below this, a scan says that it covered little of the site
VIEWER_PROFILES = USER_PROFILES      # old name, kept for callers
ACTIVE_STATES = ("queued", "running", "stopping")

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, username TEXT NOT NULL, origin TEXT NOT NULL,
  profile TEXT NOT NULL, state TEXT NOT NULL, phase TEXT NOT NULL DEFAULT '', progress INTEGER NOT NULL DEFAULT 0,
  pinned TEXT NOT NULL DEFAULT '[]', stop_requested INTEGER NOT NULL DEFAULT 0, error TEXT, report_path TEXT,
  alerts INTEGER NOT NULL DEFAULT 0, risk_json TEXT NOT NULL DEFAULT '{}', started_at TEXT, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS scan_events (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, at TEXT NOT NULL, message TEXT NOT NULL);
"""


class ScanRefused(ValueError):
    """The request breaks a rule; the message is safe to show to the user."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    migrate.migrate(conn, MIGRATIONS)
    return conn


# Step 1 is the schema above. Later steps change databases that already exist.
MIGRATIONS = migrate.load("scans")      # src/triage/migrations/scans/NNNN_*.sql (Module 10)

# Who decided a lab target: it is approved by the allowlist itself, not by a person.
ALLOWLIST_DECIDER = "lab allowlist"


@dataclass
class Limits:
    max_per_user_per_hour: int = 5
    max_per_user_per_day: int = 20
    cooldown_s: int = 60
    max_job_s: int = 3600          # whole job, all phases together
    spider_max_s: int = 600
    ajax_max_s: int = 180
    active_max_s: int = 1800
    poll_s: float = 2.0
    threads: int = 2
    delay_ms: int = 0              # ZAP active-scan delay between requests (0 = none)
    min_free_mb: int = 1024        # free memory needed to start a scan that sends attacks (half for others)


# Limits an administrator may change on the Scan settings page: name -> (lowest, highest, description).
# The bounds keep every value safe: no setting can remove a limit or make ZAP hammer the lab.
SETTINGS = {
    "max_per_user_per_hour": (1, 20, "Scans per user per hour"),
    "max_per_user_per_day": (1, 100, "Scans per user per day"),
    "cooldown_s": (0, 3600, "Cool-down after any scan (seconds)"),
    "max_job_s": (300, 7200, "Longest a whole scan may run (seconds)"),
    "spider_max_s": (60, 1800, "Spider time limit (seconds)"),
    "ajax_max_s": (60, 900, "AJAX spider time limit (seconds)"),
    "active_max_s": (60, 3600, "Active scan time limit (seconds)"),
    "threads": (1, 5, "ZAP threads per host"),
    "delay_ms": (0, 2000, "ZAP active-scan delay per request (milliseconds; 200 = at most 5 per second per thread)"),
    "min_free_mb": (0, 8192, "Free memory needed to start an attacking scan (MB; half for Quick; 0 = no check)"),
}


def load_limits(conn: sqlite3.Connection, base: Limits | None = None) -> Limits:
    """Defaults, overridden by what an administrator saved."""
    lim = base or Limits()
    for key, value in conn.execute("SELECT key, value FROM scan_settings").fetchall():
        if key in SETTINGS:
            lo, hi, _ = SETTINGS[key]
            setattr(lim, key, min(hi, max(lo, int(value))))
    return lim


def save_setting(conn: sqlite3.Connection, key: str, raw: str, admin: str) -> int:
    if key not in SETTINGS:
        raise ScanRefused("unknown setting")
    lo, hi, label = SETTINGS[key]
    raw = (raw or "").strip()
    if not raw.isdigit() or len(raw) > 6:
        raise ScanRefused(f"{label}: give a whole number")
    value = int(raw)
    if not lo <= value <= hi:
        raise ScanRefused(f"{label}: must be between {lo} and {hi}")
    conn.execute("INSERT INTO scan_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                 (key, value, admin, _now()))
    conn.commit()
    return value


def settings_rows(conn: sqlite3.Connection) -> dict[str, sqlite3.Row]:
    return {r["key"]: r for r in conn.execute("SELECT * FROM scan_settings").fetchall()}


def event(conn: sqlite3.Connection, job_id: int, message: str) -> None:
    conn.execute("INSERT INTO scan_events (job_id, at, message) VALUES (?, ?, ?)", (job_id, _now(), message[:500]))
    conn.commit()


def _set(conn: sqlite3.Connection, job_id: int, **kw) -> None:
    cols = ", ".join(f"{k} = ?" for k in kw)
    conn.execute(f"UPDATE scan_jobs SET {cols} WHERE id = ?", (*kw.values(), job_id))
    conn.commit()


def recover(conn: sqlite3.Connection) -> int:
    """Jobs left running by a crash or restart cannot be resumed: mark them failed (and drop their logins)."""
    cur = conn.execute("UPDATE scan_jobs SET state='failed', error='interrupted: the dashboard restarted', finished_at=? "
                       "WHERE state IN ('queued','running','stopping')", (_now(),))
    conn.execute("DELETE FROM scan_credentials WHERE kind = 'job'")
    conn.commit()
    return cur.rowcount


# ---- authorised scope (beyond the lab allowlist) -------------------------------------------------
#
# An administrator may add an origin they own or are authorised to test: their own VM, another lab
# machine, an address on 192.168.x.x. Each entry records who added it and the authorisation they
# relied on. A public internet address needs the extra allow_public mark. Revoking an entry keeps the
# row (for the audit trail) and stops new scans at once; create_job checks the scope on every job.


def load_scope(conn: sqlite3.Connection) -> scanguard.Scope:
    rows = conn.execute("SELECT origin, allow_public FROM authorised_scope WHERE active = 1").fetchall()
    keys = {scanguard.host_port_key(r["origin"]): bool(r["allow_public"]) for r in rows}
    return scanguard.Scope(frozenset(keys), frozenset(k for k, pub in keys.items() if pub))


def add_scope(conn: sqlite3.Connection, url: str, admin: str, authorisation: str, allow_public: bool) -> int:
    try:
        origin = scanguard.parse_origin(url)
    except SafetyError as exc:
        raise ScanRefused(str(exc)) from None
    authorisation = " ".join((authorisation or "").split())[:500]
    if len(authorisation) < 5:
        raise ScanRefused("say who authorised testing this address (for example: my own VM, or the written permission "
                          "and its reference)")
    if scanguard.is_lab(origin):
        raise ScanRefused(f"{origin} is already on the lab allowlist")
    if conn.execute("SELECT 1 FROM authorised_scope WHERE origin = ? AND active = 1", (origin,)).fetchone():
        raise ScanRefused(f"{origin} is already in the authorised scope")
    host, port = scanguard._host_port(origin)  # noqa: SLF001
    try:
        addrs = scanguard.resolve(host, port)
        scanguard.check_addresses(addrs, host, allow_public)
    except SafetyError as exc:
        hint = "" if allow_public else " If it is a public address you are authorised to test, tick the public-address box."
        raise ScanRefused(f"{exc}.{hint}") from None
    cur = conn.execute("INSERT INTO authorised_scope (origin, added_by, added_at, authorisation, allow_public) "
                       "VALUES (?, ?, ?, ?, ?)", (origin, admin, _now(), authorisation, int(bool(allow_public))))
    conn.commit()
    return cur.lastrowid


def revoke_scope(conn: sqlite3.Connection, scope_id: int, admin: str) -> str:
    row = conn.execute("SELECT * FROM authorised_scope WHERE id = ? AND active = 1", (scope_id,)).fetchone()
    if row is None:
        raise ScanRefused("no such active scope entry")
    conn.execute("UPDATE authorised_scope SET active = 0, revoked_by = ?, revoked_at = ? WHERE id = ?", (admin, _now(), scope_id))
    conn.execute("UPDATE scan_schedules SET enabled = 0, last_message = 'paused: its address was removed from the scope' "
                 "WHERE target_id IN (SELECT id FROM scan_targets WHERE origin = ?)", (row["origin"],))
    conn.commit()
    return row["origin"]


def scope_rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM authorised_scope ORDER BY active DESC, id DESC").fetchall()


_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]{0,199}$")


def parse_excludes(text: str) -> tuple[str, ...]:
    """Paths (one per line or comma-separated) the scan must not visit, such as /admin or /checkout."""
    out = []
    for part in re.split(r"[\n,]+", text or ""):
        part = part.strip()
        if not part:
            continue
        if not part.startswith("/"):
            part = "/" + part
        if not _PATH.match(part):
            raise ScanRefused(f"excluded path {part[:40]!r}: give a path such as /admin, without spaces or a query")
        out.append(part)
    if len(out) > 10:
        raise ScanRefused("at most 10 excluded paths")
    return tuple(dict.fromkeys(out))


# ---- targets ------------------------------------------------------------------------------------
#
# A target is an origin a user asks to scan. Lab origins (on the allowlist) are approved at once.
# Anything else is recorded as pending for an administrator, who can reject it but cannot approve it
# while it is off the allowlist: approval never widens what may be scanned. create_job still runs the
# full scan guard (allowlist, private addresses, pinned DNS) on every job, approved target or not.


def request_target(conn: sqlite3.Connection, owner: str, url: str, description: str = "") -> int:
    """Record a target request and return its id (an existing request by the same user is reused)."""
    try:
        origin = scanguard.parse_origin(url)
    except SafetyError as exc:
        raise ScanRefused(str(exc)) from None
    description = " ".join((description or "").split())[:200]
    old = conn.execute("SELECT id FROM scan_targets WHERE owner = ? AND origin = ?", (owner, origin)).fetchone()
    if old:
        return old[0]
    lab = scanguard.in_scope_list(origin, load_scope(conn))
    auto = scanguard.is_lab(origin)
    now = _now()
    cur = conn.execute("INSERT INTO scan_targets (created_at, owner, origin, description, is_lab, status, decided_by, decided_at) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (now, owner, origin, description, int(lab), "approved" if auto else "pending",
                        ALLOWLIST_DECIDER if auto else None, now if auto else None))
    conn.commit()
    return cur.lastrowid


def target(conn: sqlite3.Connection, target_id: int, owner: str | None = None):
    """One target; with `owner`, only if it is that user's (otherwise None)."""
    row = conn.execute("SELECT * FROM scan_targets WHERE id = ?", (target_id,)).fetchone()
    return row if row is not None and (owner is None or row["owner"] == owner) else None


def targets(conn: sqlite3.Connection, owner: str | None = None, status: str | None = None) -> list[sqlite3.Row]:
    where, args = [], []
    for col, val in (("owner", owner), ("status", status)):
        if val:
            where.append(f"{col} = ?")
            args.append(val)
    sql = "SELECT * FROM scan_targets" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC"
    return conn.execute(sql, args).fetchall()


def decide_target(conn: sqlite3.Connection, target_id: int, admin: str, approve: bool) -> str:
    """Approve or reject a target. Approval is refused unless the origin is in scope now (allowlist or authorised)."""
    row = target(conn, target_id)
    if row is None:
        raise ScanRefused("no such target")
    in_scope = scanguard.in_scope_list(row["origin"], load_scope(conn))
    if approve and not in_scope:
        raise ScanRefused(f"{row['origin']} is not on the lab allowlist or in the authorised scope, so it cannot be "
                          "approved for scanning; add it to the authorised scope first")
    status = "approved" if approve else "rejected"
    conn.execute("UPDATE scan_targets SET status = ?, is_lab = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                 (status, int(in_scope), admin, _now(), target_id))
    conn.commit()
    return status


def check_memory(the_plan: "scancats.Plan", limits: Limits, free_mb=None) -> None:
    """Refuse to start a scan when the machine is short of memory (ZAP grows during active scans, and a VM
    that runs out of memory freezes). Unknown free memory never blocks."""
    need = limits.min_free_mb if the_plan.sends_attacks else limits.min_free_mb // 2
    have = (free_mb or sysinfo.mem_available_mb)() if need else None
    if have is not None and have < need:
        raise ScanRefused(
            f"not enough free memory: {have} MB available, {need} MB needed for this scan. Close other programs "
            "(for example VS Code or Burp), stop lab apps you are not scanning, or give the VM more RAM")


def create_job(conn: sqlite3.Connection, username: str, url: str, profile: str, confirmed: bool,
               limits: Limits = Limits(), resolver=scanguard.resolve, now: datetime | None = None,
               target_id: int | None = None, parent_job_id: int | None = None,
               free_mb=None, cred: "scanauth.Credential | None" = None, excludes: tuple[str, ...] = (),
               schedule_id: int | None = None, cred_from: tuple[str, int] | None = None) -> int:
    """Validate everything and insert a queued job. Raises ScanRefused with a readable reason.

    `cred` is a login to use (stored encrypted for the job); `cred_from` copies a stored one (a schedule's)."""
    try:
        the_plan = scancats.plan(profile)
    except ValueError as exc:
        raise ScanRefused(str(exc)) from None
    check_memory(the_plan, limits, free_mb)
    if not confirmed:
        raise ScanRefused("tick the box to confirm this is a target you own or are authorised to scan")
    scope = load_scope(conn)
    try:
        origin, addrs = scanguard.check_target(url, resolver, scope)
    except SafetyError as exc:
        raise ScanRefused(str(exc)) from None
    if cred is not None and cred.method in ("form", "json") and not scanguard.in_scope(cred.config["login_url"], origin):
        raise ScanRefused("the login URL must be on the scan target's own address")
    now = now or datetime.now(timezone.utc)
    if conn.execute("SELECT 1 FROM scan_jobs WHERE state IN ('queued','running','stopping')").fetchone():
        raise ScanRefused("another scan is already running; wait for it to finish or stop it")
    hour_ago = (now - timedelta(hours=1)).isoformat(timespec="seconds")
    n = conn.execute("SELECT COUNT(*) FROM scan_jobs WHERE username = ? AND created_at >= ?", (username, hour_ago)).fetchone()[0]
    if n >= limits.max_per_user_per_hour:
        raise ScanRefused(f"limit reached: {limits.max_per_user_per_hour} scans per hour per user")
    day_ago = (now - timedelta(days=1)).isoformat(timespec="seconds")
    n = conn.execute("SELECT COUNT(*) FROM scan_jobs WHERE username = ? AND created_at >= ?", (username, day_ago)).fetchone()[0]
    if n >= limits.max_per_user_per_day:
        raise ScanRefused(f"daily quota reached: {limits.max_per_user_per_day} scans per user in 24 hours")
    last = conn.execute("SELECT finished_at FROM scan_jobs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
    if last:
        wait = limits.cooldown_s - (now - datetime.fromisoformat(last[0])).total_seconds()
        if wait > 0:
            raise ScanRefused(f"cool-down: wait {int(wait) + 1} more seconds before the next scan")
    options = {"public": scanguard.allows_public(origin, scope), "in_scope_by": "lab allowlist" if scanguard.is_lab(origin)
               else "authorised scope", "excludes": list(excludes), "login": None}
    cur = conn.execute("INSERT INTO scan_jobs (created_at, username, origin, profile, state, pinned, target_id, parent_job_id, "
                       "options_json, schedule_id) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)",
                       (now.isoformat(timespec="seconds"), username, origin, profile, json.dumps(sorted(addrs)), target_id,
                        parent_job_id, json.dumps(options), schedule_id))
    jid = cur.lastrowid
    conn.commit()
    if cred is not None:
        scanauth.save(conn, "job", jid, cred)
    elif cred_from is not None:
        scanauth.copy(conn, cred_from, ("job", jid))
    info = scanauth.public_info(conn, "job", jid)
    if info is not None:
        options["login"] = {k: v for k, v in info.items()}
        _set(conn, jid, options_json=json.dumps(options))
    event(conn, jid, f"queued {profile} scan of {origin} by {username}" + (" with a login" if info else "")
          + (f"; excluded paths {', '.join(excludes)}" if excludes else ""))
    return jid


def request_stop(conn: sqlite3.Connection, job_id: int) -> bool:
    cur = conn.execute("UPDATE scan_jobs SET stop_requested = 1, state = CASE WHEN state='running' THEN 'stopping' ELSE state END "
                       "WHERE id = ? AND state IN ('queued','running','stopping')", (job_id,))
    conn.commit()
    return cur.rowcount > 0


def job(conn: sqlite3.Connection, job_id: int, owner: str | None = None):
    """One job; with `owner`, only if it is that user's (otherwise None)."""
    row = conn.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
    return row if row is not None and (owner is None or row["username"] == owner) else None


def history(conn: sqlite3.Connection, limit: int = 50, owner: str | None = None, *, state: str | None = None,
            user: str | None = None, target: str | None = None) -> list[sqlite3.Row]:
    """Scan jobs, newest first. `owner` restricts to one user (non-admins); the other filters narrow further."""
    where, args = [], []
    for col, val in (("username", owner), ("username", user), ("state", state)):
        if val:
            where.append(f"{col} = ?")
            args.append(val)
    if target:
        where.append("origin LIKE ? ESCAPE '\\'")
        args.append("%" + target.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    sql = "SELECT * FROM scan_jobs" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
    return conn.execute(sql, (*args, limit)).fetchall()


def duration_s(row) -> int | None:
    """Seconds between start and finish (or now, while running); None if it never started."""
    if not row["started_at"]:
        return None
    end = datetime.fromisoformat(row["finished_at"]) if row["finished_at"] else datetime.now(timezone.utc)
    return max(0, int((end - datetime.fromisoformat(row["started_at"])).total_seconds()))


def rename_owner(conn: sqlite3.Connection, old: str, new: str) -> None:
    conn.execute("UPDATE scan_jobs SET username = ? WHERE username = ?", (new, old))
    conn.execute("UPDATE scan_targets SET owner = ? WHERE owner = ?", (new, old))
    conn.commit()


def events(conn: sqlite3.Connection, job_id: int, limit: int = 60) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM scan_events WHERE job_id = ? ORDER BY id DESC LIMIT ?", (job_id, limit)).fetchall()


def filter_report(data: dict, origin: str) -> tuple[dict, int]:
    """Drop alert instances whose URL is not on the target origin. Returns (report, dropped)."""
    dropped = 0
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            keep = []
            for inst in alert.get("instances", []):
                if scanguard.in_scope(inst.get("uri", ""), origin):
                    keep.append(inst)
                else:
                    dropped += 1
            alert["instances"] = keep
            alert["count"] = str(len(keep))
        site["alerts"] = [a for a in site.get("alerts", []) if a["instances"]]
    data["site"] = [s for s in data.get("site", []) if s.get("alerts")]
    return data, dropped


def _excluded(url: str, origin: str, excludes: tuple[str, ...]) -> bool:
    from urllib.parse import urlsplit
    path = urlsplit(url).path or "/"          # the path only: the host part may or may not name the default port
    return scanguard.in_scope(url, origin) and any(path.startswith(p) for p in excludes)


def _redact_finding(f, cred):
    import dataclasses
    return dataclasses.replace(f, **{k: cred.redact_obj(v) for k, v in dataclasses.asdict(f).items()
                                     if isinstance(v, (str, list, dict))})


def _redacted(conn, job_id, exc) -> str:
    try:
        cred = scanauth.load(conn, "job", job_id)
    except Exception:  # noqa: BLE001
        cred = None
    return cred.redact(exc) if cred else str(exc)


def _risk(findings) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def execute(conn: sqlite3.Connection, job_id: int, zap, out_dir: str | Path = "data/scans",
            limits: Limits = Limits(), resolver=scanguard.resolve, sleep=time.sleep, clock=time.monotonic,
            builtin=None, advisor_client=None) -> None:
    """Run one job to the end with the engines its profile needs.

    `zap` is a ZapClient (or a fake in tests); `builtin` a BuiltinEngine (default: real pinned HTTP);
    `advisor_client` an LLM client for the AI-Assisted profile (default: the configured local model).
    """
    from triage.engines.base import Target
    from triage.engines.builtin_engine import BuiltinEngine
    from triage.engines.zap_engine import ZapEngine

    j = job(conn, job_id)
    origin, pinned = j["origin"], frozenset(json.loads(j["pinned"]))
    opts = json.loads(j["options_json"] or "{}")
    public = bool(opts.get("public"))
    excludes = tuple(opts.get("excludes") or ())
    final = "done"
    open_handles = []
    findings: list[scanfindings.ScanFinding] = []

    def stopped() -> bool:
        return bool(conn.execute("SELECT stop_requested FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()[0])

    def drain(eng, h) -> None:
        for line in h.drain():
            event(conn, job_id, line)

    job_began = clock()

    def drive(eng, h, lo: int, hi: int) -> bool:
        """Poll an engine to the end. Returns True if it was stopped (on request or by the whole-job time limit)."""
        last_phase = None
        while True:
            if stopped():
                eng.stop(h)
                drain(eng, h)
                return True
            if clock() - job_began > limits.max_job_s:
                eng.stop(h)
                drain(eng, h)
                event(conn, job_id, f"the whole scan hit its time limit ({limits.max_job_s} s) and was stopped")
                return True
            pct = eng.progress(h)
            drain(eng, h)
            if h.phase != last_phase:
                last_phase = h.phase
                if h.phase:
                    _set(conn, job_id, phase=h.phase)
            _set(conn, job_id, progress=lo + (hi - lo) * pct // 100)
            if h.done:
                return False
            sleep(limits.poll_s)

    try:
        plan = scancats.plan(j["profile"])
        _set(conn, job_id, state="running", started_at=_now(), phase="starting", progress=1)
        event(conn, job_id, f"profile {j['profile']}: {scancats.profile_label(j['profile'])}")
        target = Target(origin, pinned, lambda: scanguard.recheck(origin, pinned, resolver, public))
        target.recheck()
        if opts.get("in_scope_by") == "authorised scope":
            event(conn, job_id, "target is in the administrator's authorised scope" + (" (public address)" if public else ""))
        cred = scanauth.load(conn, "job", job_id)

        zeng = ZapEngine(zap, limits, clock, auth=cred, excludes=excludes)
        zh = zeng.start(target, plan)
        open_handles.append((zeng, zh))
        drain(zeng, zh)
        early = drive(zeng, zh, 2, 80 if plan.builtin else 95)
        seeds = [u for u in zeng.discovered_urls(zh) if not _excluded(u, origin, excludes)]
        # robots.txt and sitemap.xml are asked for on every site, so they say nothing about coverage
        n_pages = len({u.rstrip("/") for u in seeds if not u.endswith(("/robots.txt", "/sitemap.xml"))})
        opts["pages"] = n_pages
        _set(conn, job_id, options_json=json.dumps(opts))
        if n_pages <= FEW_PAGES and not early:
            event(conn, job_id, f"only {n_pages} address(es) found on the site: this scan covers little of it")
        findings += zeng.results(zh)
        stored = zeng.stored_responses(zh)
        drain(zeng, zh)

        responses = []
        beng = builtin or BuiltinEngine()
        if plan.builtin and not early:
            target.recheck()
            bh = beng.start(target, plan, seeds)
            open_handles.append((beng, bh))
            drain(beng, bh)
            early = drive(beng, bh, 80, 95)
            findings += beng.results(bh)
            responses = list(bh.state.get("responses", []))
        if early:
            final = "stopped"
        else:
            tech = techdetect.detect(list(responses) + stored)
            _set(conn, job_id, tech_json=json.dumps(tech))
            if tech:
                event(conn, job_id, "technologies seen: " + ", ".join(t["name"] + (f" {t['version']}" if t["version"] else "")
                                                                       for t in tech))

        _set(conn, job_id, phase="Saving report", progress=96)
        data, dropped = filter_report(zap.report(), origin)
        if cred is not None:
            # ZAP may attach the login request itself to an alert: the secret must not reach a file or a report.
            data = cred.redact_obj(data)
            findings = [_redact_finding(f, cred) for f in findings]
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        path = Path(out_dir) / f"scan-{job_id}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        scanfindings.save(conn, job_id, findings)
        (Path(out_dir) / f"scan-{job_id}.findings.json").write_text(
            json.dumps(scanfindings.to_json(scanfindings.for_job(conn, job_id)), indent=1), encoding="utf-8")
        by_engine = {e: sum(1 for f in findings if f.engine == e) for e in ("zap", "builtin")}
        event(conn, job_id, f"saved {len(findings)} findings in the unified format (ZAP {by_engine['zap']}, built-in "
                            f"{by_engine['builtin']}); ZAP report {path.name}, {dropped} out-of-scope instances dropped")
        _set(conn, job_id, report_path=str(path), alerts=len(findings), risk_json=json.dumps(_risk(findings)))

        if plan.advisor and not early:
            _set(conn, job_id, phase="AI advisor", progress=97)
            try:
                rows = scanfindings.to_json(scanfindings.for_job(conn, job_id))
                n, model = scanadvisor.propose(conn, job_id, origin, rows, advisor_client)
                event(conn, job_id, f"AI advisor ({model}, prompt {scanadvisor.PROMPT_VERSION}) proposed {n} categories; "
                                    "nothing runs until an administrator approves each one")
            except Exception as exc:  # noqa: BLE001 - the Quick results stand without the advisor
                event(conn, job_id, f"AI advisor unavailable: {str(exc)[:200]}; Quick results kept, no proposals")
    except SafetyError as exc:
        final = "failed"
        _set(conn, job_id, error=f"safety check: {exc}")
        event(conn, job_id, f"refused: {exc}")
    except Exception as exc:  # noqa: BLE001 - a scan must always end in a recorded state
        final = "failed"
        msg = _redacted(conn, job_id, exc)
        _set(conn, job_id, error=f"{type(exc).__name__}: {msg[:300]}")
        event(conn, job_id, f"failed: {msg}")
    for eng, h in reversed(open_handles):   # always put the engines back as we found them
        try:
            eng.close(h)
        except Exception as exc:  # noqa: BLE001
            event(conn, job_id, f"could not restore {eng.name} settings: {_redacted(conn, job_id, exc)}")
    scanauth.delete(conn, "job", job_id)     # the login is only kept while the job runs
    _set(conn, job_id, state=final, finished_at=_now(), progress=100 if final != "failed" else job(conn, job_id)["progress"],
         phase="")
    event(conn, job_id, f"scan {final}")


# ---- schedules (repeat scans) ---------------------------------------------------------------------
#
# A schedule repeats a scan of one approved target. It is created with the same confirmation and checks as a
# manual scan, and every run goes through create_job again (scope, DNS pinning, quotas, one scan at a time).
# A run that is refused (another scan running, quota, cool-down) is retried at the next check; a refusal
# for any other reason (target no longer approved or in scope) pauses the schedule.

EVERY = {"daily": timedelta(days=1), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}
RETRYABLE = ("another scan is already running", "limit reached", "daily quota", "cool-down", "not enough free memory")


def add_schedule(conn: sqlite3.Connection, owner: str, target_id: int, profile: str, every: str, first_run: datetime,
                 cred: "scanauth.Credential | None" = None, excludes: tuple[str, ...] = ()) -> int:
    if every not in EVERY:
        raise ScanRefused("repeat must be daily, weekly or monthly")
    t = target(conn, target_id)
    if t is None or t["status"] != "approved":
        raise ScanRefused("schedules need an approved target")
    try:
        scancats.plan(profile)
    except ValueError as exc:
        raise ScanRefused(str(exc)) from None
    cur = conn.execute("INSERT INTO scan_schedules (owner, target_id, profile, every, next_run, created_at, options_json) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (owner, target_id, profile, every, first_run.astimezone(timezone.utc).isoformat(timespec="seconds"),
                        _now(), json.dumps({"excludes": list(excludes)})))
    sid = cur.lastrowid
    conn.commit()
    if cred is not None:
        scanauth.save(conn, "schedule", sid, cred)
    return sid


def schedule(conn: sqlite3.Connection, sid: int):
    return conn.execute("SELECT * FROM scan_schedules WHERE id = ?", (sid,)).fetchone()


def schedules(conn: sqlite3.Connection, owner: str | None = None) -> list[sqlite3.Row]:
    sql = ("SELECT s.*, t.origin FROM scan_schedules s JOIN scan_targets t ON t.id = s.target_id"
           + (" WHERE s.owner = ?" if owner else "") + " ORDER BY s.id DESC")
    return conn.execute(sql, (owner,) if owner else ()).fetchall()


def delete_schedule(conn: sqlite3.Connection, sid: int) -> None:
    conn.execute("DELETE FROM scan_schedules WHERE id = ?", (sid,))
    scanauth.delete(conn, "schedule", sid)
    conn.commit()


def set_schedule_enabled(conn: sqlite3.Connection, sid: int, enabled: bool) -> None:
    conn.execute("UPDATE scan_schedules SET enabled = ?, last_message = ? WHERE id = ?",
                 (int(enabled), "resumed" if enabled else "paused by a person", sid))
    conn.commit()


def run_due(conn: sqlite3.Connection, start, limits_fn, now: datetime | None = None, resolver=scanguard.resolve,
            audit=None, may_run=None) -> list[int]:
    """Start every enabled schedule whose time has come. `start(job_id, limits)` runs a created job.

    `may_run(owner, profile)` returns "" when the owner may still start this scan, else the reason (SR-14: the
    account may have been disabled, deleted or demoted since the schedule was made); the schedule then pauses.
    Returns the job ids started. At most one job starts per call (only one scan may run at a time)."""
    now = now or datetime.now(timezone.utc)
    started = []
    due = conn.execute("SELECT * FROM scan_schedules WHERE enabled = 1 AND next_run <= ? ORDER BY next_run",
                       (now.isoformat(timespec="seconds"),)).fetchall()
    for s in due:
        t = target(conn, s["target_id"])
        opts = json.loads(s["options_json"] or "{}")
        if t is None or t["status"] != "approved":
            conn.execute("UPDATE scan_schedules SET enabled = 0, last_message = ? WHERE id = ?",
                         ("paused: the target is no longer approved", s["id"]))
            conn.commit()
            continue
        why = may_run(s["owner"], s["profile"]) if may_run else ""
        if why:
            conn.execute("UPDATE scan_schedules SET enabled = 0, last_message = ? WHERE id = ?", (f"paused: {why}"[:300], s["id"]))
            conn.commit()
            if audit:
                audit("scan_refused", s["owner"], f"schedule #{s['id']} paused: {why}"[:300])
            continue
        limits = limits_fn()
        has_cred = conn.execute("SELECT 1 FROM scan_credentials WHERE kind = 'schedule' AND ref_id = ?", (s["id"],)).fetchone()
        try:
            jid = create_job(conn, s["owner"], t["origin"], s["profile"], True, limits, resolver=resolver, now=now,
                             target_id=t["id"], excludes=tuple(opts.get("excludes") or ()), schedule_id=s["id"],
                             cred_from=("schedule", s["id"]) if has_cred else None)
        except ScanRefused as exc:
            msg = str(exc)
            if any(m in msg for m in RETRYABLE):
                conn.execute("UPDATE scan_schedules SET last_message = ? WHERE id = ?", (f"waiting: {msg}"[:300], s["id"]))
            else:
                conn.execute("UPDATE scan_schedules SET enabled = 0, last_message = ? WHERE id = ?", (f"paused: {msg}"[:300], s["id"]))
            conn.commit()
            if audit:
                audit("scan_refused", s["owner"], f"schedule #{s['id']} :: {msg}"[:300])
            continue
        nxt = datetime.fromisoformat(s["next_run"])
        while nxt <= now:
            nxt += EVERY[s["every"]]
        conn.execute("UPDATE scan_schedules SET next_run = ?, last_job_id = ?, last_message = ? WHERE id = ?",
                     (nxt.isoformat(timespec="seconds"), jid, f"started scan {jid}", s["id"]))
        conn.commit()
        event(conn, jid, f"started by schedule #{s['id']} ({s['every']})")
        if audit:
            audit("scan_start", s["owner"], f"job {jid} {s['profile']} {t['origin']} (schedule #{s['id']})")
        start(jid, limits)
        started.append(jid)
        break
    return started


class Manager:
    """Starts jobs on a background thread so the page returns at once."""

    def __init__(self, db_path: str | Path, zap_factory, out_dir: str | Path = "data/scans", limits: Limits = Limits(),
                 builtin_factory=None, advisor_factory=None):
        # Recovery of interrupted jobs is done once at dashboard start (web.create_app), not here:
        # the manager is built on the first scan, after that scan's job row already exists.
        self.db_path, self.zap_factory, self.out_dir, self.limits = str(db_path), zap_factory, out_dir, limits
        self.builtin_factory, self.advisor_factory = builtin_factory, advisor_factory

    def start(self, job_id: int, limits: Limits | None = None) -> threading.Thread:
        """Run a job; `limits` are the settings in force when it was started (default: the manager's)."""
        limits = limits or self.limits

        def work():
            conn = connect(self.db_path)
            try:
                try:
                    zap = self.zap_factory()
                except Exception as exc:  # noqa: BLE001
                    _set(conn, job_id, state="failed", error=f"cannot reach ZAP: {exc}", finished_at=_now())
                    event(conn, job_id, f"cannot reach ZAP: {exc}")
                    return
                execute(conn, job_id, zap, self.out_dir, limits,
                        builtin=self.builtin_factory() if self.builtin_factory else None,
                        advisor_client=self.advisor_factory() if self.advisor_factory else None)
            finally:
                from triage import logs
                j = job(conn, job_id)
                if j is not None:
                    logs.event("scan.finished", "warning" if j["state"] == "failed" else "info", job=job_id,
                               user=j["username"], target=j["origin"], profile=j["profile"], state=j["state"],
                               findings=j["alerts"], error=(j["error"] or "")[:300])
                conn.close()
        t = threading.Thread(target=work, name=f"scan-{job_id}", daemon=True)
        t.start()
        return t
