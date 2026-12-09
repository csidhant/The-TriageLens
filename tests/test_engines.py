"""Module 3: category map, profiles, unified findings, built-in checks and the AI advisor parser."""

import json
import re
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from triage import scanadvisor, scancats, scanfindings
from triage.engines.base import Target
from triage.engines.builtin_engine import CORS_ORIGIN, REDIRECT_PROBE, BuiltinEngine, Response, pinned_fetch

ROOT = Path(__file__).resolve().parents[1]
LAB = "http://127.0.0.1:3000/"
RULES = json.loads((ROOT / "tests" / "fixtures" / "zap-2.17.0-rules.json").read_text())

# ---- categories.yaml ----------------------------------------------------------------------------


def test_category_map_loads_and_is_well_formed():
    cats = scancats.load()
    assert len(cats) >= 20 and {"sqli", "xss", "security_headers", "cors", "access_control"} <= set(cats)
    sqli = cats["sqli"]
    assert (sqli.zap_active[0], sqli.cwe, sqli.wstg, sqli.mode) == (40018, (89,), ("WSTG-INPV-05",), "automated")  # the plan's example
    for c in cats.values():
        assert c.title and c.remediation and c.wstg and c.top10 and c.cwe
        assert c.runnable or c.mode == "assisted-manual"
    used = {b for c in cats.values() for b in c.builtin}
    assert used == set(scancats.BUILTIN_CHECKS)                  # every built-in check belongs to a category


def test_rule_ids_exist_in_zap_2_17_except_the_documented_addon_rules():
    cats = scancats.load()
    active = {r for c in cats.values() for r in c.zap_active}
    passive = {r for c in cats.values() for r in c.zap_passive}
    missing = (active - set(RULES["active"])) | (passive - set(RULES["passive"]))
    assert missing == {40046, 10063, 10094}                       # named in the categories.yaml header
    text = scancats.CATEGORIES_FILE.read_text()
    assert all(str(m) in text.split("categories:")[0] for m in missing)


def test_wstg_ids_exist_in_v4_2():
    tgz = ROOT / "data" / "kb" / "raw" / "wstg-v4.2.tar.gz"
    if not tgz.exists():
        pytest.skip("WSTG v4.2 source not fetched (triage kb-fetch wstg)")
    real = set()
    with tarfile.open(tgz) as t:
        for m in t.getmembers():
            if m.name.endswith(".md") and "4-Web_Application_Security_Testing" in m.name:
                real |= set(re.findall(r"WSTG-[A-Z]{4}-\d{2}", t.extractfile(m).read().decode("utf-8", "replace")))
    used = {w for c in scancats.load().values() for w in c.wstg}
    assert used <= real, used - real


def test_top10_agrees_with_owasp_cwe_mapping():
    d = ROOT / "data" / "kb" / "raw" / "top10-3a31f35"
    if not d.exists():
        pytest.skip("Top 10:2025 source not fetched (triage kb-fetch top10)")
    official: dict[int, set[str]] = {}
    for f in d.glob("A*_2025-*.md"):
        cat = f.name[:3] + ":2025"
        for n in re.findall(r"\[CWE-(\d+)\b", f.read_text(encoding="utf-8")):
            official.setdefault(int(n), set()).add(cat)
    for c in scancats.load().values():
        for cwe in c.cwe:
            assert official.get(cwe, set()) <= set(c.top10), (c.key, cwe, official.get(cwe))


@pytest.mark.parametrize("bad,msg", [
    ("version: 2\ncategories: {}", "version"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: magic\n", "mode"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: automated\n    zap_active: [40018]\n    cwe: [693]\n", "discouraged"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: automated\n    builtin: [rm_rf]\n", "built-in"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: automated\n", "needs at least one"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: automated\n    zap_active: [1]\n    wstg: [WSTG-X]\n", "malformed"),
    ("version: 1\ncategories:\n  x1:\n    title: T\n    mode: automated\n    zap_active: [1]\n    shell: ls\n", "unknown fields"),
    ("version: 1\ncategories:\n  x1: !!python/object/apply:os.system [ls]\n", "could not determine a constructor"),  # safe_load: no code
])
def test_bad_category_files_are_refused(bad, msg):
    with pytest.raises(Exception, match=msg):
        scancats.parse(bad)


def test_profiles():
    assert scancats.plan("quick").active_rules == () and not scancats.plan("quick").sends_attacks
    full = scancats.plan("full")
    assert full.active_rules is None and full.ajax_spider and full.sends_attacks
    s = scancats.plan("specific:sqli")
    assert s.active_rules == (40018, 40019, 40020, 40021, 40022, 40027) and s.passive_rules == () and s.builtin == ()
    c = scancats.plan("custom:cors,security_headers")
    assert c.builtin == ("cors_reflection", "security_headers") and not c.sends_attacks
    assert scancats.custom_key(["xss", "sqli", "xss"]) == "custom:sqli,xss" and scancats.custom_key(["xss"]) == "specific:xss"
    with pytest.raises(ValueError, match="assisted-manual"):
        scancats.plan("specific:access_control")
    with pytest.raises(ValueError):
        scancats.plan("custom:" + ",".join(sorted(scancats.load())[:9]))
    assert "specific:sqli" in scancats.startable_profiles() and "specific:access_control" not in scancats.startable_profiles()


# ---- unified findings -----------------------------------------------------------------------------


def test_zap_alert_becomes_a_unified_finding_with_secrets_redacted():
    a = {"pluginId": "10003", "alert": "Vulnerable JS Library", "risk": "Medium", "confidence": "Medium",
         "url": LAB + "main.js", "param": "", "evidence": "jquery-2.2.4", "cweid": "1395",
         "solution": "<p>Upgrade &amp; patch.</p>", "otherinfo": "CVE-2020-11022 CVE-2020-11023", "reference": "x CVE-2020-11022"}
    m = {"requestHeader": "GET /main.js HTTP/1.1\r\nCookie: token=abc.def; lang=en\r\nAuthorization: Bearer xyz",
         "responseHeader": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=s3cr3t; HttpOnly", "responseBody": "x" * 2000 + "jquery-2.2.4" + "y" * 2000}
    f = scanfindings.from_zap_alert(a, m)
    assert (f.method, f.category, f.mode, f.cwe, f.owasp_top10) == ("zap:10003", "vulnerable_components", "partial", [1395], ["A03:2025"])
    assert f.cve == ["CVE-2020-11022", "CVE-2020-11023"] and f.remediation == "Upgrade & patch."
    allev = f.evidence_request + f.evidence_response
    assert "abc.def" not in allev and "xyz" not in allev and "s3cr3t" not in allev
    assert "Cookie: token=[redacted]; lang=[redacted]" in f.evidence_request and "Set-Cookie: sid=[redacted]; HttpOnly" in f.evidence_response
    assert "jquery-2.2.4" in f.evidence_response and len(f.evidence_response) <= scanfindings.EXCERPT
    other = scanfindings.from_zap_alert({"pluginId": "99999", "alert": "Odd", "risk": "1", "confidence": "2", "url": LAB})
    assert (other.category, other.severity, other.confidence) == ("other", "Low", "Medium")


# ---- built-in checks ------------------------------------------------------------------------------


def _fake(pages):
    seen = []

    def fetch(target, method, url, headers=None):
        seen.append((method, url, dict(headers or {})))
        hit = pages.get(url)
        if callable(hit):
            hit = hit(headers or {})
        status, hdrs, body = hit or (404, [("Content-Type", "text/html")], "<h1>Not found</h1>")
        return Response(url, status, "X", hdrs, body, f"{method} {url}")
    return fetch, seen


def _run(pages, seeds=(), checks=scancats.BUILTIN_CHECKS, origin=LAB, budget=60):
    fetch, seen = _fake(pages)
    eng = BuiltinEngine(fetch=fetch, tls=lambda t: {"version": "TLSv1", "verified": False, "error": "self-signed"},
                        max_requests=budget)
    plan = scancats.Plan("t", "custom", builtin=tuple(checks))
    h = eng.start(Target(origin, frozenset({"127.0.0.1"})), plan, list(seeds))
    for _ in range(200):
        if eng.progress(h) == 100 and h.done:
            break
    return {(f.rule_id, f.name, f.url, f.param): f for f in eng.results(h)}, seen, h


def test_builtin_checks_find_what_they_should():
    def cors(hdrs):
        echo = [("Access-Control-Allow-Origin", hdrs["Origin"]), ("Access-Control-Allow-Credentials", "true")] if "Origin" in hdrs else []
        return 200, [("Content-Type", "application/json")] + echo, "{}"
    pages = {
        LAB: (200, [("Server", "nginx/1.30.6"), ("X-Powered-By", "Express"), ("Set-Cookie", "sid=SECRET; Path=/"),
                    ("X-Frame-Options", "SAMEORIGIN")], "<html>home</html>"),
        LAB + "api/Products": cors,
        LAB + "ftp/": (200, [], "<html><title>listing directory /ftp</title></html>"),
        LAB + "ftp/legal.md": (200, [], "legal"),
        LAB + "go?to=%2Fhome": (302, [("Location", "/home")], ""),
        LAB + "go?to=" + REDIRECT_PROBE.replace(":", "%3A").replace("/", "%2F"): (302, [("Location", REDIRECT_PROBE)], ""),
    }
    pages[LAB + "boom"] = (500, [], "Error: boom\n    at Object.<anonymous> (/app/server.js:10:5)")
    found, seen, h = _run(pages, seeds=[LAB + "api/Products", LAB + "ftp/legal.md", LAB + "go?to=%2Fhome", LAB + "boom",
                                         "http://evil.example/x", LAB + "#frag"])
    names = {k[1] for k in found}
    assert "Content-Security-Policy header not set" in names
    assert "X-Content-Type-Options header missing or not nosniff" in names
    assert not any("anti-framing" in n for n in names)                    # X-Frame-Options present
    assert "Strict-Transport-Security header not set" not in names         # only over HTTPS
    assert {"Cookie without HttpOnly: sid", "Cookie without SameSite: sid"} <= names and "Cookie without Secure: sid" not in names
    assert "CORS: request Origin reflected with credentials" in names
    assert "Open redirect to an arbitrary external URL" in names
    assert ("directory_listing", "Directory listing enabled", LAB + "ftp/", "") in found
    assert "Error details or stack trace in response" in names
    assert "Version disclosed in server header" in names and "Version disclosed in x-powered-by header" not in names  # no version
    assert "Site served over plain HTTP (no TLS)" in names
    f = found[("cookie_flags", "Cookie without HttpOnly: sid", LAB, "sid")]
    assert "SECRET" not in f.evidence_response and f.category == "cookies" and f.cwe == [1004]
    redirect = next(v for k, v in found.items() if k[0] == "open_redirect")
    assert redirect.param == "to" and redirect.owasp_top10 == ["A01:2025"]
    # safety: GET only, only the target origin, only benign probe values
    assert {m for m, _, _ in seen} == {"GET"}
    assert all(u.startswith(LAB) for _, u, _ in seen)
    assert {h.get("Origin") for _, _, h in seen} <= {None, CORS_ORIGIN}
    assert any("triagelens-check-" in u for _, u, _ in seen)               # the not-found probe


def test_builtin_https_tls_findings_and_budget():
    origin = "https://127.0.0.1:8443/"
    found, seen, h = _run({origin: (200, [("Content-Security-Policy", "default-src 'self'")], "")}, origin=origin,
                          checks=("tls", "security_headers"))
    names = {k[1] for k in found}
    assert {"Outdated TLS protocol accepted (TLSv1)", "TLS certificate not trusted", "Strict-Transport-Security header not set"} <= names
    found, seen, h = _run({}, seeds=[LAB + f"p{i}" for i in range(19)], budget=5)
    assert len(seen) == 5 and any("budget" in line for line in h.log)


def test_pinned_fetch_uses_the_pinned_address_get_only_and_no_redirects():
    got = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            got.append((self.path, self.headers.get("Host")))
            self.send_response(302)
            self.send_header("Location", "http://evil.example/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_port
    t = Target(f"http://lab.internal:{port}/", frozenset({"127.0.0.1"}))   # the name never resolves: the pinned address is used
    r = pinned_fetch(t, "GET", f"http://lab.internal:{port}/a?b=1")
    srv.shutdown()
    assert r.status == 302 and got == [("/a?b=1", f"lab.internal:{port}")]  # not followed
    with pytest.raises(ValueError, match="GET and HEAD"):
        pinned_fetch(t, "POST", f"http://lab.internal:{port}/")
    with pytest.raises(ValueError, match="outside"):
        pinned_fetch(t, "GET", "http://evil.example/")


# ---- AI advisor parsing ---------------------------------------------------------------------------


def test_advisor_parse_accepts_only_known_active_categories():
    good = scanadvisor.parse('```json\n{"proposals": [{"category": "sqli", "reason": "id parameter on /rest/products."}]}\n```')
    assert good == [("sqli", "id parameter on /rest/products.")]
    assert scanadvisor.parse("not json") == [] and scanadvisor.parse('{"proposals": "x"}') == []
    many = json.dumps({"proposals": [{"category": k, "reason": "r"} for k in scanadvisor.candidates()]})
    assert len(scanadvisor.parse(many)) == scanadvisor.MAX_PROPOSALS
    assert scanadvisor.parse('{"proposals": [{"category": "cors", "reason": "passive-only category"}]}') == []
    p = scanadvisor.build_prompt([{"category": "xss", "name": "N", "url": LAB + "a?q=1", "severity": "Low", "param": "q"}], LAB)
    assert "/a parameter q" in p and "q=1" not in p and "- sqli:" in p


def test_zap_results_read_every_page_of_alerts():
    """Live Full run on 2026-12-08: the session held 667 alerts and only the first 400 were read, which lost the
    one active-scan SQL injection alert (raised last). Results must page through all of them."""
    from triage.engines.base import Handle
    from triage.engines.zap_engine import ALERT_PAGE, ZapEngine

    passive = [{"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium",
                "confidence": "High", "url": f"{LAB}p{i}", "cweid": "693"} for i in range(ALERT_PAGE + 167)]
    sqli = {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Low",
            "url": LAB + "rest/products/search?q=x", "param": "q", "cweid": "89"}

    class Pager:
        def alerts(self, base, start=0, count=500): return (passive + [sqli])[start:start + count]
        def message(self, mid): return {}

    h = Handle("zap", Target(LAB, "127.0.0.1", lambda: True), scancats.plan("full"))
    out = ZapEngine(Pager(), None).results(h)
    assert any(f.rule_id == "40018" and f.severity == "High" and f.category == "sqli" for f in out)
