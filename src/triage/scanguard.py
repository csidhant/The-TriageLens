"""Target checks for dashboard scans: allowlist, authorised scope, SSRF and DNS-rebinding protection.

A scan may only be pointed at a target in scope. Three independent checks apply:

1. The URL must be a plain http(s) origin (no credentials, no odd characters) whose
   host:port is on the lab allowlist (safety.lab_allowlist, TRIAGE_LAB_ALLOWLIST) or in the
   authorised scope an administrator recorded (`Scope`, from the authorised_scope table).
2. Every address the host name resolves to must be loopback or private (RFC 1918 / unique
   local). Link-local (cloud metadata 169.254.x.x), multicast, unspecified and public
   addresses are refused, so an allowlisted name that is re-pointed at the internet is caught.
   The one exception: a scope entry an administrator explicitly marked as a public address
   they are authorised to test may resolve to a public address. Link-local, multicast,
   unspecified and reserved addresses are refused even then.
3. The resolved address set is pinned when the job is created and checked again before each
   phase. If it changed, the job stops (DNS rebinding).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from triage.safety import SafetyError, _host_port, lab_allowlist

_HOST_OK = re.compile(r"^[A-Za-z0-9.\-]{1,253}$|^\[[0-9A-Fa-f:]+\]$")


@dataclass(frozen=True)
class Scope:
    """Origins (host:port) an administrator authorised beyond the lab allowlist.

    `public_ok` is the subset that may resolve to a public internet address."""
    authorised: frozenset[str] = frozenset()
    public_ok: frozenset[str] = frozenset()


NO_SCOPE = Scope()


def _addr_ok(a: ipaddress._BaseAddress, allow_public: bool = False) -> bool:
    if a.is_loopback:
        return True
    if a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved:
        return False
    return a.is_private or allow_public


def resolve(host: str, port: int) -> frozenset[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafetyError(f"cannot resolve {host}: {exc}") from None
    return frozenset(i[4][0] for i in infos)


def check_addresses(addrs: frozenset[str], host: str, allow_public: bool = False) -> None:
    if not addrs:
        raise SafetyError(f"{host} resolved to no address")
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            raise SafetyError(f"{host} resolved to an unreadable address") from None
        if not _addr_ok(ip, allow_public):
            raise SafetyError(f"refusing {host}: it resolves to {a}, which is not "
                              + ("an address that may be scanned" if allow_public else "a loopback or private lab address"))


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


_DEFAULT_PORT = re.compile(r"^(?:(http://[^/]+):80|(https://[^/]+):443)/?$")


def plain_origin(origin: str) -> str:
    """The origin as browsers and ZAP write it: "http://a.example/", not "http://a.example:80/"."""
    m = _DEFAULT_PORT.match(origin)
    return (m[1] or m[2]) + "/" if m else origin


def origin_regex(origin: str) -> str:
    """Regex for the start of every URL on the origin. A default port may be written or left out: a rule that
    knew only one spelling would miss links (context) or scan excluded paths (excludes)."""
    base = re.escape(plain_origin(origin).rstrip("/"))
    if plain_origin(origin) == origin:
        return base
    return base + ("(?::443)?" if origin.startswith("https:") else "(?::80)?")


def zap_base(origin: str) -> str:
    """The prefix ZAP's views filter by. With a default port it has no closing slash, so it covers both
    spellings; callers still check every URL with in_scope."""
    return plain_origin(origin).rstrip("/") if plain_origin(origin) != origin else origin


def is_lab(origin: str) -> bool:
    host, port = _host_port(origin)
    return f"{host}:{port}" in lab_allowlist()


def host_port_key(origin: str) -> str:
    host, port = _host_port(origin)
    return f"{host}:{port}"


def in_scope_list(origin: str, scope: Scope = NO_SCOPE) -> bool:
    """On the lab allowlist, or in the administrator's authorised scope."""
    return is_lab(origin) or host_port_key(origin) in scope.authorised


def allows_public(origin: str, scope: Scope = NO_SCOPE) -> bool:
    return host_port_key(origin) in scope.public_ok


def normalise_target(url: str, scope: Scope = NO_SCOPE) -> str:
    """Return the origin (scheme://host:port/) of an in-scope URL, or raise SafetyError."""
    origin = parse_origin(url)
    if not in_scope_list(origin, scope):
        raise SafetyError(f"{host_port_key(origin)} is not on the lab allowlist (TRIAGE_LAB_ALLOWLIST) or in the "
                          "authorised scope; an administrator can add it on the Targets page")
    return origin


def check_target(url: str, resolver=resolve, scope: Scope = NO_SCOPE) -> tuple[str, frozenset[str]]:
    """Full check. Returns (origin, pinned addresses)."""
    origin = normalise_target(url, scope)
    host, port = _host_port(origin)
    addrs = resolver(host, port)
    check_addresses(addrs, host, allows_public(origin, scope))
    return origin, addrs


def recheck(origin: str, pinned: frozenset[str], resolver=resolve, allow_public: bool = False) -> None:
    """Call before each scan phase. Raises if the name now points somewhere else."""
    host, port = _host_port(origin)
    now = resolver(host, port)
    check_addresses(now, host, allow_public)
    if now != pinned:
        raise SafetyError(f"{host} now resolves to {sorted(now)} instead of {sorted(pinned)}: stopped (possible DNS rebinding)")


def in_scope(url: str, origin: str) -> bool:
    """True when a URL found during the scan is on the same origin as the target."""
    try:
        return _host_port(url) == _host_port(origin)
    except SafetyError:
        return False
