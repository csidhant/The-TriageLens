"""Structured log (Module 10): one JSON object per line in data/logs/triage.jsonl.

Every audit event (sign-ins, scans started, stopped, refused, approved, imports, exports and admin actions)
is written here as well as to the audit table, and so are scan job outcomes from the runner. A line looks like
  {"ts": "2026-12-09T07:20:01+00:00", "level": "info", "event": "audit.scan_start", "user": "alice", ...}

Secrets never reach the file: fields whose name looks like a secret (password, code, csrf, token, key, secret)
are dropped, and every known secret value from the secrets file is replaced by [secret] in what remains.
The file rotates at 1 MB and keeps 5 old files. `TRIAGE_LOG_FILE` moves it; `TRIAGE_LOG_FILE=off` turns it off.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_FILE = "data/logs/triage.jsonl"
_SECRET_FIELD = re.compile(r"pass|code|csrf|token|secret|key|cookie|authorization", re.I)
_lock = threading.Lock()
_loggers: dict[str, logging.Logger] = {}


def _target() -> str:
    return os.environ.get("TRIAGE_LOG_FILE", DEFAULT_FILE)


def _logger(path: str) -> logging.Logger:
    with _lock:
        if path not in _loggers:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            lg = logging.getLogger(f"triage.structured.{len(_loggers)}")
            lg.setLevel(logging.INFO)
            lg.propagate = False
            h = logging.handlers.RotatingFileHandler(path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(message)s"))
            lg.addHandler(h)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            _loggers[path] = lg
        return _loggers[path]


def clean(fields: dict) -> dict:
    """Fields safe to log: secret-looking names dropped, known secret values replaced."""
    from triage import secretstore
    out = {}
    for k, v in fields.items():
        if _SECRET_FIELD.search(k):
            continue
        if isinstance(v, str):
            v = secretstore.redact(v)
        elif not isinstance(v, (int, float, bool, type(None))):
            v = secretstore.redact(str(v))
        out[k] = v
    return out


def event(name: str, level: str = "info", **fields) -> dict:
    """Write one line; returns what was written (for tests). Never raises: logging must not break a request."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "level": level, "event": name, **clean(fields)}
    path = _target()
    if path == "off":
        return rec
    try:
        _logger(path).log(logging.WARNING if level == "warning" else logging.ERROR if level == "error" else logging.INFO,
                          json.dumps(rec, ensure_ascii=False, sort_keys=False))
    except Exception:  # noqa: BLE001
        pass
    return rec


def close_all() -> None:
    with _lock:
        for lg in _loggers.values():
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)
        _loggers.clear()
