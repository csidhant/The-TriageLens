"""Target checks for dashboard scans: allowlist, SSRF and DNS-rebinding protection.

A scan may only be pointed at a lab target. Three independent checks apply:

1. The URL must be a plain http(s) origin (no credentials, no odd characters) whose
   host:port is on the lab allowlist (safety.lab_allowlist, TRIAGE_LAB_ALLOWLIST).
2. Every address the host name resolves to must be loopback or private (RFC 1918 / unique
   local). Link-local (cloud metadata 169.254.x.x), multicast, unspecified and public
   addresses are refused, so an allowlisted name that is re-pointed at the internet is caught.
3. The resolved address set is pinned when the job is created and checked again before each
   phase. If it changed, the job stops (DNS rebinding).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

from triage.safety import SafetyError, _host_port, lab_allowlist

_HOST_OK = re.compile(r"^[A-Za-z0-9.\-]{1,253}$|^\[[0-9A-Fa-f:]+\]$")


def _addr_ok(a: ipaddress._BaseAddress) -> bool:
    if a.is_loopback:
        return True
    if a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved:
        return False
    return a.is_private


def resolve(host: str, port: int) -> frozenset[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafetyError(f"cannot resolve {host}: {exc}") from None
    return frozenset(i[4][0] for i in infos)


def check_addresses(addrs: frozenset[str], host: str) -> None:
    if not addrs:
        raise SafetyError(f"{host} resolved to no address")
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            raise SafetyError(f"{host} resolved to an unreadable address") from None
        if not _addr_ok(ip):
            raise SafetyError(f"refusing {host}: it resolves to {a}, which is not a loopback or private lab address")


def add_scheme(url: str) -> str:
    """Accept '127.0.0.1:3000' as 'http://127.0.0.1:3000' (https:// for ports 443 and 8443).

    Only adds a missing scheme; the allowlist and address checks still apply afterwards.
    """
    if "://" in url:
        return url
    port = url.split("/", 1)[0].rpartition(":")[2]
    return ("https://" if port in ("443", "8443") else "http://") + url


def parse_origin(url: str) -> str:
    """Return the origin (scheme://host:port/) of a well-formed URL, or raise SafetyError.

    Checks the form only, not the allowlist: used to record a target request that an admin then reviews.
    """
    url = (url or "").strip()
    if not url or len(url) > 300 or any(c in url for c in " \t\r\n\\"):
        raise SafetyError("the target is empty, too long or contains forbidden characters")
    url = add_scheme(url)
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise SafetyError("credentials in the target URL are not allowed")
    if parts.fragment or parts.query:
        raise SafetyError("give the target as a plain address without a query or fragment")
    host, port = _host_port(url)
    if not _HOST_OK.match(host):
        raise SafetyError("the host name has forbidden characters")
    return f"{parts.scheme}://{host}:{port}/"


def is_lab(origin: str) -> bool:
    host, port = _host_port(origin)
    return f"{host}:{port}" in lab_allowlist()


def normalise_target(url: str) -> str:
    """Return the origin (scheme://host:port/) of an allowlisted lab URL, or raise SafetyError."""
    origin = parse_origin(url)
    if not is_lab(origin):
        host, port = _host_port(origin)
        raise SafetyError(f"{host}:{port} is not on the lab allowlist (TRIAGE_LAB_ALLOWLIST)")
    return origin


def check_target(url: str, resolver=resolve) -> tuple[str, frozenset[str]]:
    """Full check. Returns (origin, pinned addresses)."""
    origin = normalise_target(url)
    host, port = _host_port(origin)
    addrs = resolver(host, port)
    check_addresses(addrs, host)
    return origin, addrs


def recheck(origin: str, pinned: frozenset[str], resolver=resolve) -> None:
    """Call before each scan phase. Raises if the name now points somewhere else."""
    host, port = _host_port(origin)
    now = resolver(host, port)
    check_addresses(now, host)
    if now != pinned:
        raise SafetyError(f"{host} now resolves to {sorted(now)} instead of {sorted(pinned)}: stopped (possible DNS rebinding)")


def in_scope(url: str, origin: str) -> bool:
    """True when a URL found during the scan is on the same origin as the target."""
    try:
        return _host_port(url) == _host_port(origin)
    except SafetyError:
        return False
