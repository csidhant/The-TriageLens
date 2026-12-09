"""TriageLens's own checks: non-destructive GET and HEAD requests only.

Checks (names as in categories.yaml):
  security_headers   CSP, X-Content-Type-Options, anti-framing, Referrer-Policy, HSTS (HTTPS only)
  cookie_flags       HttpOnly, Secure (HTTPS), SameSite on every Set-Cookie seen
  cors_reflection    sends a harmless Origin (https://cors-check.invalid) and looks for it echoed back
  tls                for HTTPS: protocol version and certificate validity; for HTTP: notes that there is no TLS
  open_redirect      for query parameters that look like redirect targets: swaps in https://redirect-check.invalid/
                     and reads the Location header without following it
  directory_listing  GETs parent directories of discovered URLs and looks for an index page
  verbose_errors     looks for stack traces and database errors in responses, including a request for a
                     path that does not exist
  version_banners    product versions in Server, X-Powered-By and similar headers

Requests go only to the job's pinned address (with the Host header set), never follow redirects, read
at most 256 KB, and stop after a fixed budget. No check sends attack strings: the only values it adds are
an Origin header and a URL in the reserved .invalid domain, which cannot resolve.
"""

from __future__ import annotations

import http.client
import re
import secrets
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from triage import scancats, scanguard
from triage.engines.base import Engine, Handle, Target
from triage.safety import _host_port
from triage.scancats import Plan
from triage.scanfindings import ScanFinding, excerpt, fill_from_category

USER_AGENT = "TriageLens-builtin-checks/1.0 (lab scanner)"
CORS_ORIGIN = "https://cors-check.invalid"
REDIRECT_PROBE = "https://redirect-check.invalid/triagelens"
MAX_BODY = 256 * 1024
MAX_REQUESTS = 60
MAX_PAGES = 20
PER_POLL = 3
TIMEOUT_S = 10

REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirect_url", "redirecturl", "url", "next", "to", "return", "returnurl",
                   "return_to", "returnto", "goto", "dest", "destination", "continue", "target", "r", "u", "forward"}
LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]|"
                     r"<title>\s*listing directory /", re.I)
ERRORS = [re.compile(p) for p in (
    r"Traceback \(most recent call last\)", r"\bat [\w$.<>]+ \(/[^)\s]+:\d+:\d+\)", r"java\.lang\.[A-Za-z]+Exception",
    r"<b>(?:Fatal error|Warning|Notice)</b>:.{0,200} on line <b>\d+</b>", r"(?:Fatal error|Warning|Notice): .{0,200} on line \d+",
    r"SQLSTATE\[", r"You have an error in your SQL syntax", r"\bORA-\d{5}\b", r"Microsoft OLE DB Provider",
    r"Unhandled [Ee]xception", r"Stack trace:", r"\bat Object\.<anonymous>")]
VERSION = re.compile(r"\d+\.\d+")
BANNERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


@dataclass
class Response:
    url: str
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: str
    request: str

    def header(self, name: str) -> str | None:
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def head_text(self) -> str:
        return f"HTTP/1.1 {self.status} {self.reason}\n" + "\n".join(f"{k}: {v}" for k, v in self.headers)


def pinned_fetch(target: Target, method: str, url: str, headers: dict[str, str] | None = None, *,
                 verify: bool = False) -> Response:
    """One request to the pinned address. GET and HEAD only; redirects are not followed."""
    if method not in ("GET", "HEAD"):
        raise ValueError("built-in checks send GET and HEAD only")
    if not scanguard.in_scope(url, target.origin):
        raise ValueError(f"{url} is outside {target.origin}")
    host, port = _host_port(target.origin)
    addr = sorted(target.pinned)[0]
    raw = socket.create_connection((addr.split("%")[0], port), timeout=TIMEOUT_S)
    try:
        sock = raw
        if target.origin.startswith("https:"):
            ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: SLF001
            sock = ctx.wrap_socket(raw, server_hostname=host.strip("[]"))
        conn = http.client.HTTPConnection(host.strip("[]"), port, timeout=TIMEOUT_S)
        conn.sock = sock
        parts = urlsplit(url)
        path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
        hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close", **(headers or {})}
        conn.request(method, path, headers=hdrs)
        r = conn.getresponse()
        try:
            body = r.read(MAX_BODY) if method == "GET" else b""
        except http.client.IncompleteRead as exc:   # the server closed a chunked body early: keep what arrived
            body = exc.partial[:MAX_BODY]
        req = f"{method} {path} HTTP/1.1\nHost: {host}:{port}\n" + "\n".join(f"{k}: {v}" for k, v in hdrs.items())
        return Response(url, r.status, r.reason, list(r.getheaders()), body.decode("utf-8", "replace"), req)
    finally:
        raw.close()


def tls_probe(target: Target) -> dict:
    """Protocol version and certificate check for an HTTPS origin."""
    host, port = _host_port(target.origin)
    addr = sorted(target.pinned)[0]
    out = {"version": None, "verified": False, "error": ""}
    for verify in (True, False):
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: SLF001
        try:
            with socket.create_connection((addr, port), timeout=TIMEOUT_S) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host.strip("[]")) as s:
                out["version"] = s.version()
                out["verified"] = verify
                return out
        except ssl.SSLCertVerificationError as exc:
            out["error"] = str(exc)[:200]
        except (OSError, ssl.SSLError) as exc:
            out["error"] = str(exc)[:200]
            if not verify:
                return out
    return out


def _cat(check: str):
    return scancats.by_builtin().get(check)


def _finding(check: str, name: str, url: str, severity: str, confidence: str, resp: Response | None, match: str = "",
             param: str = "", cwe: list[int] | None = None) -> ScanFinding:
    f = ScanFinding("builtin", check, name, "other", url, severity, confidence, param=param,
                    evidence_request=resp.request if resp else "",
                    evidence_response=excerpt(resp.head_text, resp.body, match) if resp else "",
                    evidence_match=match[:500], cwe=list(cwe or []))
    return fill_from_category(f, _cat(check))


class BuiltinEngine(Engine):
    name = "builtin"

    def __init__(self, fetch=pinned_fetch, tls=tls_probe, max_requests: int = MAX_REQUESTS, max_pages: int = MAX_PAGES):
        self.fetch, self.tls, self.max_requests, self.max_pages = fetch, tls, max_requests, max_pages

    def start(self, target: Target, plan: Plan, seeds: list[str] | None = None) -> Handle:
        h = Handle(self.name, target, plan)
        checks = [c for c in plan.builtin if c in scancats.BUILTIN_CHECKS]
        pages, seen = [target.origin], {target.origin}
        for u in seeds or []:
            u = u.split("#", 1)[0]
            if len(pages) >= self.max_pages:
                break
            if u not in seen and len(u) <= 500 and scanguard.in_scope(u, target.origin):
                seen.add(u)
                pages.append(u)
        h.state.update(checks=checks, pages=pages, queue=[("page", u) for u in pages], responses=[], findings=[],
                       requests=0, total=0, keys=set())
        h.state["queue"].append(("missing", target.origin.rstrip("/") + f"/triagelens-check-{secrets.token_hex(4)}"))
        h.state["total"] = len(h.state["queue"])
        h.phase = "Built-in checks"
        h.note(f"built-in checks {checks} on {len(pages)} page(s), at most {self.max_requests} GET/HEAD requests")
        return h

    # ---- planning after the pages are fetched -------------------------------------------------

    def _plan_followups(self, h: Handle) -> None:
        checks, origin, q = h.state["checks"], h.target.origin, []
        if "cors_reflection" in checks:
            for u in h.state["pages"][:3]:
                q.append(("cors", u))
        if "open_redirect" in checks:
            n = 0
            for u in h.state["pages"]:
                parts = urlsplit(u)
                params = parse_qsl(parts.query, keep_blank_values=True)
                for i, (k, v) in enumerate(params):
                    if n >= 10:
                        break
                    if k.lower() in REDIRECT_PARAMS or v.startswith(("http://", "https://", "/")):
                        new = params[:i] + [(k, REDIRECT_PROBE)] + params[i + 1:]
                        q.append(("redirect", urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new), "")), k))
                        n += 1
        if "directory_listing" in checks:
            dirs: list[str] = []
            for u in h.state["pages"]:
                path = urlsplit(u).path
                segs = [s for s in path.split("/") if s]
                for depth in range(1, len(segs) + (1 if path.endswith("/") else 0)):
                    d = origin.rstrip("/") + "/" + "/".join(segs[:depth]) + "/"
                    if d not in dirs and d != origin:
                        dirs.append(d)
            q += [("listing", d) for d in dirs[:10]]
        if "tls" in checks:
            q.append(("tls", origin))
        h.state["queue"] += q
        h.state["total"] += len(q)
        h.state["planned"] = True

    # ---- work -----------------------------------------------------------------------------------

    def _get(self, h: Handle, url: str, headers=None) -> Response | None:
        if h.state["requests"] >= self.max_requests:
            return None
        h.state["requests"] += 1
        try:
            return self.fetch(h.target, "GET", url, headers)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            h.note(f"GET {urlsplit(url).path[:80]} failed: {str(exc)[:120]}")
            return None

    def _add(self, h: Handle, f: ScanFinding) -> None:
        key = (f.rule_id, f.name, f.url, f.param)
        if key not in h.state["keys"]:
            h.state["keys"].add(key)
            h.state["findings"].append(f)

    def _step(self, h: Handle, item) -> None:
        kind, url = item[0], item[1]
        if kind in ("page", "missing"):
            r = self._get(h, url)
            if r is not None:
                h.state["responses"].append(r)
        elif kind == "cors":
            r = self._get(h, url, {"Origin": CORS_ORIGIN})
            acao = r.header("Access-Control-Allow-Origin") if r else None
            if r is not None and acao == CORS_ORIGIN:
                creds = (r.header("Access-Control-Allow-Credentials") or "").lower() == "true"
                self._add(h, _finding("cors_reflection", "CORS: request Origin reflected" + (" with credentials" if creds else ""),
                                      url, "High" if creds else "Medium", "High", r, f"Access-Control-Allow-Origin: {acao}"))
        elif kind == "redirect":
            r = self._get(h, url)
            loc = r.header("Location") if r else None
            if r is not None and 300 <= r.status < 400 and loc and loc.startswith("https://redirect-check.invalid"):
                self._add(h, _finding("open_redirect", "Open redirect to an arbitrary external URL", url, "Medium", "High", r,
                                      f"Location: {loc}", param=item[2]))
        elif kind == "listing":
            r = self._get(h, url)
            if r is not None and r.status == 200:
                m = LISTING.search(r.body)
                if m:
                    self._add(h, _finding("directory_listing", "Directory listing enabled", url, "Medium", "High", r, m.group(0)))
        elif kind == "tls":
            self._tls(h)

    def _tls(self, h: Handle) -> None:
        origin = h.target.origin
        if not origin.startswith("https:"):
            self._add(h, _finding("tls", "Site served over plain HTTP (no TLS)", origin, "Info", "High", None,
                                  cwe=[319]))
            return
        h.state["requests"] += 1
        info = self.tls(h.target)
        if info.get("version") in ("SSLv3", "TLSv1", "TLSv1.1"):
            self._add(h, _finding("tls", f"Outdated TLS protocol accepted ({info['version']})", origin, "Medium", "High", None,
                                  match=str(info["version"]), cwe=[326]))
        if info.get("version") and not info.get("verified"):
            self._add(h, _finding("tls", "TLS certificate not trusted", origin, "Medium", "High", None,
                                  match=info.get("error", ""), cwe=[295]))

    def _analyse(self, h: Handle) -> None:
        checks, origin = h.state["checks"], h.target.origin
        rs: list[Response] = h.state["responses"]
        root = next((r for r in rs if r.url == origin), None)
        if "security_headers" in checks and root is not None:
            def hv(name):
                return (root.header(name) or "").strip()
            csp = hv("Content-Security-Policy")
            missing = []
            if not csp:
                missing.append(("Content-Security-Policy header not set", "Medium"))
            if hv("X-Content-Type-Options").lower() != "nosniff":
                missing.append(("X-Content-Type-Options header missing or not nosniff", "Low"))
            if not hv("X-Frame-Options") and "frame-ancestors" not in csp.lower():
                missing.append(("No anti-framing protection (X-Frame-Options or CSP frame-ancestors)", "Medium"))
            if not hv("Referrer-Policy"):
                missing.append(("Referrer-Policy header not set", "Info"))
            if origin.startswith("https:") and not hv("Strict-Transport-Security"):
                missing.append(("Strict-Transport-Security header not set", "Low"))
            for name, sev in missing:
                self._add(h, _finding("security_headers", name, origin, sev, "High", root))
        if "cookie_flags" in checks:
            for r in rs:
                for sc in r.all("Set-Cookie"):
                    cname = sc.split("=", 1)[0].strip()
                    attrs = {a.strip().split("=", 1)[0].lower() for a in sc.split(";")[1:]}
                    match = f"Set-Cookie: {cname}="
                    if "httponly" not in attrs:
                        self._add(h, _finding("cookie_flags", f"Cookie without HttpOnly: {cname}", r.url, "Low", "High", r, match,
                                              param=cname, cwe=[1004]))
                    if "samesite" not in attrs:
                        self._add(h, _finding("cookie_flags", f"Cookie without SameSite: {cname}", r.url, "Low", "High", r, match,
                                              param=cname, cwe=[1275]))
                    if origin.startswith("https:") and "secure" not in attrs:
                        self._add(h, _finding("cookie_flags", f"Cookie without Secure: {cname}", r.url, "Low", "High", r, match,
                                              param=cname, cwe=[614]))
        if "verbose_errors" in checks:
            for r in rs:
                for rx in ERRORS:
                    m = rx.search(r.body)
                    if m:
                        self._add(h, _finding("verbose_errors", "Error details or stack trace in response", r.url, "Low", "Medium",
                                              r, m.group(0)))
                        break
        if "version_banners" in checks:
            for r in rs:
                for name in BANNERS:
                    v = r.header(name)
                    if v and VERSION.search(v):
                        self._add(h, _finding("version_banners", f"Version disclosed in {name} header", origin, "Low", "High",
                                              r, f"{r.headers[[k.lower() for k, _ in r.headers].index(name)][0]}: {v}"))
        if "directory_listing" in checks:
            for r in rs:
                m = LISTING.search(r.body) if r.status == 200 else None
                if m:
                    self._add(h, _finding("directory_listing", "Directory listing enabled", r.url, "Medium", "High", r, m.group(0)))

    def progress(self, h: Handle) -> int:
        if h.done:
            return 100
        for _ in range(PER_POLL):
            if not h.state["queue"]:
                if not h.state.get("planned"):
                    self._plan_followups(h)
                    continue
                break
            item = h.state["queue"].pop(0)
            if item[0] != "tls" and h.state["requests"] >= self.max_requests:
                h.note(f"request budget of {self.max_requests} reached; {len(h.state['queue']) + 1} checks skipped")
                h.state["queue"].clear()
                break
            self._step(h, item)
        if not h.state["queue"] and h.state.get("planned"):
            self._analyse(h)
            h.note(f"built-in checks finished: {h.state['requests']} requests, {len(h.state['findings'])} findings")
            h.done = True
            return 100
        done = h.state["total"] - len(h.state["queue"])
        return min(99, 100 * done // max(1, h.state["total"]))

    def stop(self, h: Handle) -> None:
        h.note("Built-in checks stopped on request")
        if h.state.get("responses"):
            self._analyse(h)       # keep what the fetched pages already show
        h.stopped = h.done = True

    def results(self, h: Handle) -> list[ScanFinding]:
        return list(h.state.get("findings", []))
