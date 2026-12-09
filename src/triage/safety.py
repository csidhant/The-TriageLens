"""Lab-safety and privacy guards (NFR1, NFR2).

NFR1: evidence must never leave the laptop, so the LLM server must be on a
loopback address, or on a host-only adapter you list explicitly.
NFR2: anything the tool itself sends to a web target must go to the lab.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

# host:port pairs that count as the lab. Override with TRIAGE_LAB_ALLOWLIST
# (comma-separated) if you change ports.
DEFAULT_LAB_ALLOWLIST = frozenset({"127.0.0.1:3000", "localhost:3000", "juice-shop:3000"})


class SafetyError(RuntimeError):
    pass


def _host_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SafetyError(f"not an http(s) URL: {url!r} (write it like http://127.0.0.1:3000)")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.hostname.lower(), port


def lab_allowlist() -> frozenset[str]:
    raw = os.environ.get("TRIAGE_LAB_ALLOWLIST")
    if not raw:
        return DEFAULT_LAB_ALLOWLIST
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def assert_lab_target(url: str) -> None:
    """Raise SafetyError unless `url` points at an allowlisted lab address."""
    host, port = _host_port(url)
    if f"{host}:{port}" not in lab_allowlist():
        raise SafetyError(f"refusing non-lab target {host}:{port}")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def assert_local_llm(url: str) -> None:
    """Raise SafetyError unless the LLM server is on this machine.

    A host-only adapter address (for a VM) is allowed only if it is listed in
    TRIAGE_LLM_HOSTONLY, so the exception is a deliberate, logged choice.
    """
    host, _ = _host_port(url)
    if _is_loopback(host):
        return
    extra = {h.strip().lower() for h in os.environ.get("TRIAGE_LLM_HOSTONLY", "").split(",") if h.strip()}
    if host in extra:
        return
    raise SafetyError(f"refusing LLM server at {host}: evidence must stay on this laptop")
