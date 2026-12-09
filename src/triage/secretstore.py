"""Secrets (Module 10): kept in one env file outside the project folder, never in a database or a log.

The file is `~/.config/triagelens/secrets.env` (or `$TRIAGE_SECRETS_FILE`), mode 0600, with lines like
`export TRIAGE_ZAP_KEY=...`, so shell scripts can `source` it and Python reads it here. It holds:

  TRIAGE_FLASK_SECRET   signs dashboard sessions
  TRIAGE_TOTP_KEY       Fernet key that encrypts each user's MFA secret in data/web_users.db
  TRIAGE_ZAP_KEY        ZAP API key (also passed to the ZAP container)
  TRIAGE_DVWA_DB_PASSWORD   DVWA lab database password (passed to the DVWA containers)

An environment variable of the same name wins over the file (tests use this). The file is refused if other
users can read it or if it lies inside the project folder, where it could be copied or published with the code.
`triage secrets-init` creates it, keeping values that already exist (from the environment, kali.env or the
old data/web_secret.key) and generating the rest.
"""
from __future__ import annotations

import os
import re
import secrets as _secrets
import stat
from pathlib import Path

NAMES = ("TRIAGE_FLASK_SECRET", "TRIAGE_TOTP_KEY", "TRIAGE_ZAP_KEY", "TRIAGE_DVWA_DB_PASSWORD")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)=(.*)$")
_cache: dict[str, dict[str, str]] = {}


class SecretsError(RuntimeError):
    """The secrets file is unsafe or unreadable; the message says how to fix it."""


def path() -> Path:
    raw = os.environ.get("TRIAGE_SECRETS_FILE", "")
    return Path(raw).expanduser() if raw else Path.home() / ".config" / "triagelens" / "secrets.env"


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def check(p: Path) -> None:
    """Refuse a file other users can read or write, or one inside the project folder."""
    rp = p.resolve()
    if rp == PROJECT_ROOT or PROJECT_ROOT in rp.parents:
        raise SecretsError(f"{p} is inside the project folder; keep secrets outside it (default ~/.config/triagelens/secrets.env)")
    mode = stat.S_IMODE(rp.stat().st_mode)
    if mode & 0o077:
        raise SecretsError(f"{p} can be read by other users (mode {mode:o}); run: chmod 600 {p}")


def read(p: Path | None = None) -> dict[str, str]:
    """The file's KEY=value pairs ({} if it does not exist)."""
    p = p or path()
    if not p.exists():
        return {}
    check(p)
    out = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            out[m.group(1)] = _unquote(m.group(2))
    return out


def get(name: str, default: str = "") -> str:
    """The secret from the environment, else from the secrets file, else `default`."""
    if os.environ.get(name):
        return os.environ[name]
    p = path()
    key = str(p)
    if key not in _cache:
        _cache[key] = read(p)
    return _cache[key].get(name, default)


def clear_cache() -> None:
    _cache.clear()


def _quote(v: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_\-+=/.:@]*", v):
        return v
    return "'" + v.replace("'", "'\"'\"'") + "'"


def init(p: Path | None = None, *, kali_env: Path | None = None, old_flask_key: Path | None = None) -> dict[str, str]:
    """Create or complete the secrets file. Existing values are kept; returns {name: where it came from}.

    Sources, first found wins: the file itself, the environment, kali.env (old place for the ZAP and DVWA
    keys), data/web_secret.key (old Flask key, so signed-in sessions stay valid); otherwise a new random value.
    """
    from cryptography.fernet import Fernet
    p = p or path()
    have = read(p) if p.exists() else {}
    legacy = {}
    if kali_env and kali_env.exists():
        for line in kali_env.read_text(encoding="utf-8").splitlines():
            m = _LINE.match(line)
            if m and m.group(1) in NAMES:
                legacy[m.group(1)] = _unquote(m.group(2))
    if old_flask_key and old_flask_key.exists() and old_flask_key.stat().st_size:
        legacy["TRIAGE_FLASK_SECRET"] = old_flask_key.read_bytes().hex()
    fresh = {"TRIAGE_FLASK_SECRET": lambda: _secrets.token_hex(32),
             "TRIAGE_TOTP_KEY": lambda: Fernet.generate_key().decode(),
             "TRIAGE_ZAP_KEY": lambda: _secrets.token_urlsafe(32),
             "TRIAGE_DVWA_DB_PASSWORD": lambda: _secrets.token_urlsafe(24)}
    values, origin = {}, {}
    for n in NAMES:
        for where, src in (("secrets file", have), ("environment", os.environ), ("kali.env", legacy)):
            if src.get(n):
                values[n], origin[n] = src[n], where
                break
        else:
            values[n], origin[n] = fresh[n](), "generated"
    if old_flask_key and origin["TRIAGE_FLASK_SECRET"] == "kali.env":
        origin["TRIAGE_FLASK_SECRET"] = str(old_flask_key)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    body = ("# TriageLens secrets (Module 10). Mode 0600; keep outside the project folder; never commit or share.\n"
            "# Shell scripts read it with `. ~/.config/triagelens/secrets.env`; Python with triage.secretstore.\n"
            + "".join(f"export {n}={_quote(values[n])}\n" for n in NAMES))
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(p, 0o600)
    check(p)
    clear_cache()
    return origin


def redact(text: str) -> str:
    """`text` with every known secret value replaced by [secret]: used by the structured log."""
    for n in NAMES:
        v = get(n)
        if v and len(v) >= 8:
            text = text.replace(v, "[secret]")
    return text
