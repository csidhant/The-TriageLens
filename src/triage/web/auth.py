"""Accounts, passwords, TOTP multi-factor authentication and the audit log.

Kept in its own SQLite file (data/web_users.db), separate from the evaluation
register, so the dashboard never writes to the experiment data.

Security choices (see docs/web_dashboard.md):
- passwords hashed with scrypt (werkzeug), minimum 12 characters;
- TOTP as in RFC 6238 (30 s step, 6 digits, HMAC-SHA1), so any authenticator
  app works; a code can be used only once (replay protection);
- 5 failed attempts lock the account for 15 minutes;
- every security event is written to the audit log.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD = 12
MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
TOTP_STEP = 30
TOTP_DIGITS = 6
ISSUER = "Triage dashboard"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    totp_secret TEXT,
    totp_confirmed INTEGER NOT NULL DEFAULT 0,
    totp_last_counter INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    created_by TEXT,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    username TEXT,
    event TEXT NOT NULL,
    detail TEXT,
    remote TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


ROLES = ("admin", "user")
ROLE_ALIASES = {"viewer": "user"}     # v1 called the non-admin role "viewer" (plan Module 7: map it to user)

# Step 1 (Module 7): the role "viewer" becomes "user"; SQLite cannot change a CHECK constraint in place, so
# the file rebuilds the table with the new one and copies every row, with viewer mapped to user.
from triage import migrate, secretstore  # noqa: E402

MIGRATIONS = migrate.load("web_users")      # src/triage/migrations/web_users/NNNN_*.sql (Module 10)


def role_of(raw: str | None) -> str:
    """A valid role name, accepting the old name "viewer"; ValueError for anything else."""
    r = ROLE_ALIASES.get(raw or "", raw or "")
    if r not in ROLES:
        raise ValueError("Role must be admin or user.")
    return r


def connect(path: str | Path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    migrate.migrate(conn, MIGRATIONS)
    if secretstore.get("TRIAGE_TOTP_KEY"):
        seal_existing(conn)
    return conn


# ---- TOTP (RFC 6238) ----------------------------------------------------------


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_at(secret_b32: str, when: float, digits: int = TOTP_DIGITS) -> str:
    return _hotp(secret_b32, int(when // TOTP_STEP), digits)


def totp_match(secret_b32: str, code: str, *, when: float | None = None, last_counter: int = 0) -> int | None:
    """Return the matching time-step counter (allowing one step of clock drift), or None.

    A counter at or below last_counter is refused, so a code cannot be replayed.
    """
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == TOTP_DIGITS):
        return None
    now = int((time.time() if when is None else when) // TOTP_STEP)
    for counter in (now - 1, now, now + 1):
        if counter > last_counter and hmac.compare_digest(_hotp(secret_b32, counter), code):
            return counter
    return None


def provisioning_uri(username: str, secret_b32: str) -> str:
    label = quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(ISSUER)}&digits={TOTP_DIGITS}&period={TOTP_STEP}"


# ---- passwords -----------------------------------------------------------------


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if username and username.lower() in password.lower():
        return "Password must not contain the username."
    if len(set(password)) < 6:
        return "Password is too repetitive."
    return None


def generate_temp_password() -> str:
    return secrets.token_urlsafe(12)


# ---- users ---------------------------------------------------------------------


def audit(conn: sqlite3.Connection, event: str, username: str | None = None, detail: str = "", remote: str = "") -> None:
    conn.execute("INSERT INTO audit (at, username, event, detail, remote) VALUES (?, ?, ?, ?, ?)",
                 (_now(), username, event, detail, remote))
    conn.commit()
    from triage import logs
    logs.event("audit." + event, user=username, detail=detail, remote=remote)


def create_user(conn: sqlite3.Connection, username: str, password: str, role: str = "user",
                created_by: str | None = None, must_change: bool = True) -> None:
    username = username.strip()
    if not username or not username.replace("_", "").replace("-", "").replace(".", "").isalnum() or len(username) > 40:
        raise ValueError("Username may use letters, digits, '.', '-' and '_' (max 40).")
    role = role_of(role)
    problem = password_problem(password, username)
    if problem:
        raise ValueError(problem)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, must_change_password, created_at, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (username, generate_password_hash(password, method="scrypt"), role, int(must_change), _now(), created_by))
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ValueError("That username already exists.") from None
    conn.commit()
    audit(conn, "user_created", username, f"role={role} by={created_by or 'cli'}")


def get_user(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def user_by_id(conn: sqlite3.Connection, uid: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def list_users(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM users ORDER BY username").fetchall()


# dummy hash so a login for an unknown user costs the same time as a real one
_DUMMY_HASH = generate_password_hash("not-a-real-password-xx", method="scrypt")


def check_password(conn: sqlite3.Connection, username: str, password: str, remote: str = "") -> tuple[sqlite3.Row | None, str]:
    """Return (user, "") on success or (None, reason). The reason is for the audit log, not the user."""
    user = get_user(conn, username)
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        audit(conn, "login_failed", username, "unknown user", remote)
        return None, "unknown"
    if not user["active"] or user["locked_until"] > time.time():
        # SR-08: spend the same time as a real check, so the reply time does not reveal the account state
        check_password_hash(_DUMMY_HASH, password)
    if not user["active"]:
        audit(conn, "login_failed", user["username"], "account disabled", remote)
        return None, "disabled"
    if user["locked_until"] > time.time():
        audit(conn, "login_failed", user["username"], "account locked", remote)
        return None, "locked"
    if not check_password_hash(user["password_hash"], password):
        register_failure(conn, user, "bad password", remote)
        return None, "bad password"
    return user, ""


def register_failure(conn: sqlite3.Connection, user: sqlite3.Row, why: str, remote: str = "") -> None:
    failures = user["failed_logins"] + 1
    locked = time.time() + LOCK_SECONDS if failures >= MAX_FAILURES else 0
    conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                 (0 if locked else failures, locked, user["id"]))
    conn.commit()
    audit(conn, "login_failed", user["username"], why + ("; account locked for 15 minutes" if locked else ""), remote)


def login_succeeded(conn: sqlite3.Connection, user: sqlite3.Row, remote: str = "") -> None:
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0, last_login = ? WHERE id = ?", (_now(), user["id"]))
    conn.commit()
    audit(conn, "login_ok", user["username"], "", remote)


SEALED = "fernet:"      # prefix of an encrypted MFA secret in the users table (Module 10)


def _fernet():
    from cryptography.fernet import Fernet
    key = secretstore.get("TRIAGE_TOTP_KEY")
    if not key:
        raise secretstore.SecretsError("TRIAGE_TOTP_KEY is not set: run `triage secrets-init` to create the secrets file")
    return Fernet(key.encode())


def seal(secret: str) -> str:
    """An MFA secret encrypted for storage (Fernet: AES-128-CBC with HMAC-SHA256), key from the secrets file."""
    return SEALED + _fernet().encrypt(secret.encode()).decode()


def totp_secret_of(user) -> str | None:
    """The user's MFA secret in clear, for checking a code or showing it once at enrolment."""
    v = user["totp_secret"]
    if not v:
        return None
    if not v.startswith(SEALED):
        return v                    # written before Module 10; seal_existing() encrypts it at the next connect
    from cryptography.fernet import InvalidToken
    try:
        return _fernet().decrypt(v[len(SEALED):].encode()).decode()
    except InvalidToken as exc:
        raise secretstore.SecretsError("an MFA secret cannot be decrypted with TRIAGE_TOTP_KEY (wrong key file?)") from exc


def seal_existing(conn: sqlite3.Connection) -> int:
    """Encrypt every MFA secret still stored in clear; returns how many were changed."""
    rows = conn.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret != ''"
                        " AND totp_secret NOT LIKE 'fernet:%'").fetchall()
    for r in rows:
        conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (seal(r["totp_secret"]), r["id"]))
    conn.commit()
    return len(rows)


def verify_totp(conn: sqlite3.Connection, user: sqlite3.Row, code: str, remote: str = "") -> bool:
    secret = totp_secret_of(user)
    if not secret:
        return False
    counter = totp_match(secret, code, last_counter=user["totp_last_counter"])
    if counter is None:
        register_failure(conn, user, "bad MFA code", remote)
        return False
    conn.execute("UPDATE users SET totp_last_counter = ? WHERE id = ?", (counter, user["id"]))
    conn.commit()
    return True


def start_totp_enrolment(conn: sqlite3.Connection, user: sqlite3.Row) -> str:
    secret = new_totp_secret()
    conn.execute("UPDATE users SET totp_secret = ?, totp_confirmed = 0, totp_last_counter = 0 WHERE id = ?",
                 (seal(secret), user["id"]))
    conn.commit()
    return secret


def confirm_totp(conn: sqlite3.Connection, user: sqlite3.Row) -> None:
    conn.execute("UPDATE users SET totp_confirmed = 1 WHERE id = ?", (user["id"],))
    conn.commit()
    audit(conn, "mfa_enrolled", user["username"])


def set_password(conn: sqlite3.Connection, user: sqlite3.Row, new_password: str, *, by: str | None = None,
                 must_change: bool = False) -> None:
    problem = password_problem(new_password, user["username"])
    if problem:
        raise ValueError(problem)
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?",
                 (generate_password_hash(new_password, method="scrypt"), int(must_change), user["id"]))
    conn.commit()
    audit(conn, "password_reset" if by else "password_changed", user["username"], f"by={by}" if by else "")


def reset_mfa(conn: sqlite3.Connection, user: sqlite3.Row, by: str) -> None:
    conn.execute("UPDATE users SET totp_secret = NULL, totp_confirmed = 0, totp_last_counter = 0 WHERE id = ?", (user["id"],))
    conn.commit()
    audit(conn, "mfa_reset", user["username"], f"by={by}")


def set_active(conn: sqlite3.Connection, user: sqlite3.Row, active: bool, by: str) -> None:
    if not active and user["role"] == "admin":
        admins = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]
        if admins <= 1:
            raise ValueError("You cannot disable the last active admin.")
    conn.execute("UPDATE users SET active = ?, failed_logins = 0, locked_until = 0 WHERE id = ?", (int(active), user["id"]))
    conn.commit()
    audit(conn, "user_enabled" if active else "user_disabled", user["username"], f"by={by}")


def recent_audit(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def check_username(username: str) -> str:
    username = (username or "").strip()
    if not username or not username.replace("_", "").replace("-", "").replace(".", "").isalnum() or len(username) > 40:
        raise ValueError("Username may use letters, digits, '.', '-' and '_' (max 40).")
    return username


def edit_user(conn: sqlite3.Connection, user: sqlite3.Row, *, username: str | None = None, role: str | None = None, by: str) -> list[str]:
    """Change a user's name and/or role. Returns what changed. Ends the user's sessions when the role changes."""
    changes = []
    if role is not None:
        role = role_of(role)
    if role is not None and role != user["role"]:
        if user["role"] == "admin":
            admins = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]
            if admins <= 1:
                raise ValueError("You cannot remove the role of the last active admin.")
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user["id"]))
        changes.append(f"role {user['role']} -> {role}")
    new = check_username(username) if username is not None else user["username"]
    if new != user["username"]:
        try:
            conn.execute("UPDATE users SET username = ? WHERE id = ?", (new, user["id"]))
        except sqlite3.IntegrityError:
            conn.rollback()
            raise ValueError("That username already exists.") from None
        changes.append(f"username {user['username']} -> {new}")
    conn.commit()
    if changes:
        audit(conn, "user_edited", new, "; ".join(changes) + f" by={by}")
    return changes
