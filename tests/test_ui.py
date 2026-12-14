"""The redesigned interface (written by Claude Code): new-scan form, issue grouping, tabs, practice sites, assets."""
import re
from types import SimpleNamespace

import pytest

from triage import issues, practice, scanguard, scans
from triage.parsers import upload

from test_scans import LAB, res
from test_vapt_features import _post, _wait, conn, web                          # noqa: F401 (fixtures)
from test_web import env                                                       # noqa: F401

SECRET = "S3cret-never-in-a-url"


def _f(name, sev, final="Not analysed", **kw):
    return {"name": name, "severity": sev, "category": "security_headers", "cwe": ["693"], "owasp_top10": [], "remediation": "",
            "decision": SimpleNamespace(final=final), **kw}


def test_issues_group_by_name_worst_first_and_lose_nothing():
    fs = [_f("CSP", "Medium"), _f("XSS", "High"), _f("CSP", "Medium", "Likely", remediation="set it"), _f("Server", "Informational")]
    g = issues.group(fs)
    assert [(i["name"], i["severity"], i["count"]) for i in g] == [("XSS", "High", 1), ("CSP", "Medium", 2), ("Server", "Info", 1)]
    assert g[1]["remediation"] == "set it" and sum(i["count"] for i in g) == len(fs)
    assert issues.severity_counts(fs) == {"Critical": 0, "High": 1, "Medium": 2, "Low": 0, "Info": 1}


def test_new_scan_form_offers_admins_everything_and_users_quick_only(web):
    app, users, admin, alice, _ = web
    page = admin.get("/scans/new?profile=specific:xss").get_data(as_text=True)
    assert 'value="custom" checked' in page and re.search(r'value="xss" checked', page)
    assert 'value="standard:pci_dss_4"' in page or 'value="standard:' in page
    assert 'value="quick" checked' in admin.get("/scans/new?profile=<script>").get_data(as_text=True)
    _post(alice, "/targets/new", origin=LAB, authorised="yes")
    page = alice.get("/scans/new?profile=full").get_data(as_text=True)
    assert 'value="quick" checked' in page and 'value="full"' not in page and 'value="standard:' not in page


def test_refused_scan_keeps_the_choices_but_never_the_login(web):
    _, _, admin, _, _ = web
    r = _post(admin, "/scans/start", target=LAB, profile="full", login_method="basic", login_username="bob", login_password=SECRET)
    loc = r.headers["Location"]
    assert r.status_code == 302 and "/scans/new" in loc and "profile=full" in loc and SECRET not in loc and "bob" not in loc
    r = _post(admin, "/scans/start", target=f"http://bob:{SECRET}@127.0.0.1:3000/", profile="quick", confirm="yes")
    assert "/scans/new" in r.headers["Location"] and SECRET not in r.headers["Location"]


def test_scan_page_tabs_and_grouped_issues(web):
    _, _, admin, _, _ = web
    _post(admin, "/scans/start", target=LAB, profile="quick", confirm="yes")
    _wait(admin, 1)
    page = admin.get("/scans/1?tab=issues").get_data(as_text=True)
    assert 'id="tab-issues" checked' in page and 'class="issue issue-' in page
    assert 'id="tab-overview" checked' in admin.get("/scans/1?tab=nope").get_data(as_text=True)


def test_scan_page_warns_only_when_few_pages_were_found(web):
    _, _, admin, _, tmp = web
    _post(admin, "/scans/start", target=LAB, profile="quick", confirm="yes")
    _wait(admin, 1)
    c = scans.connect(tmp / "s.db")
    for n, warned in ((1, True), (scans.FEW_PAGES, True), (scans.FEW_PAGES + 1, False)):
        with c:
            c.execute("UPDATE scan_jobs SET options_json=? WHERE id=1", (f'{{"pages": {n}}}',))
        assert ("This scan saw very little of the site" in admin.get("/scans/1").get_data(as_text=True)) is warned, n
    c.close()


def test_practice_site_needs_the_box_and_becomes_a_ready_target(web, monkeypatch):
    _, _, admin, alice, tmp = web
    monkeypatch.setattr(scanguard, "resolve", res("44.228.249.3"))
    site = practice.SITES[0].url
    form = {"origin": site, "authorisation": practice.AUTHORISATION, "allow_public": "yes"}
    assert _post(alice, "/targets/scope", confirm="yes", **form).status_code == 403
    _post(admin, "/targets/scope", **form)
    c = scans.connect(tmp / "s.db")
    assert not scans.load_scope(c).authorised                                  # nothing without the tick
    _post(admin, "/targets/scope", confirm="yes", **form)
    (t,) = scans.targets(c, owner="admin")
    assert t["status"] == "approved" and scanguard.in_scope_list(t["origin"], scans.load_scope(c))
    assert "<em>added</em>" in admin.get("/targets").get_data(as_text=True)
    c.close()


def test_pages_have_no_inline_style_or_script_and_only_assets_are_cached(web):
    _, _, admin, _, _ = web
    _post(admin, "/scans/start", target=LAB, profile="quick", confirm="yes")
    _wait(admin, 1)
    for path in ("/home", "/scans", "/scans/new", "/scans/1", "/targets", "/uploads", "/compare", "/scans/1/compliance", "/about"):
        r = admin.get(path)
        page = r.get_data(as_text=True)
        assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store", path
        assert "style=" not in page and "<script" not in page and not re.search(r"\son[a-z]+=", page), path
    css = re.search(r'href="(/static/app\.css\?v=[0-9a-f]{10})"', page).group(1)
    r = admin.get(css)
    assert "immutable" in r.headers["Cache-Control"] and "font-src 'self'" in r.headers["Content-Security-Policy"]
    assert admin.get("/static/fonts/inter.woff2").status_code == 200
    assert admin.get("/static/../web_users.db?v=1").status_code == 404


@pytest.mark.parametrize("head", [b"%PDF-1.7\n", b"PK\x03\x04rest"])
def test_importing_a_pdf_or_office_file_says_what_to_do(head):
    with pytest.raises(upload.UploadError, match="Export the report from ZAP or Burp as XML or JSON"):
        upload.detect(head + b"x" * 50)


# ---- script redirects and thin coverage -------------------------------------------------------------

def test_redirect_target_reads_script_and_meta_redirects_only_on_pages_without_links():
    from triage.engines.zap_engine import redirect_target as rt
    u = "http://a.test/"
    assert rt(u, '<script>window.location="process.php?file=Generics/index.nsp";</script>') == u + "process.php?file=Generics/index.nsp"
    assert rt(u, "<script>location.replace('/app#top')</script>") == u + "app"
    assert rt(u, '<META http-equiv="refresh" content="0; url=/home?a=1&amp;b=2">') == u + "home?a=1&b=2"
    assert rt(u, '<a href="/x">x</a><script>location="/y"</script>') is None and rt(u, "<p>hi</p>") is None
    import time
    t = time.perf_counter()
    rt(u, "<meta " * 4000 + "location=" * 3000)                               # a hostile page must not stall the scan
    assert time.perf_counter() - t < 1.0


class RedirectZap:
    """First page only redirects by script; records where the spider was started."""
    def __new__(cls, to):
        from test_scans import FakeZap

        class Z(FakeZap):
            def messages(self, base, start=0, count=20):
                return [{"requestHeader": f"GET {LAB.rstrip('/')} HTTP/1.1", "responseHeader": "", "responseBody": ""},
                        {"requestHeader": f"GET {LAB} HTTP/1.1", "responseHeader": "HTTP/1.1 200 OK",
                         "responseBody": f"<script>window.location='{to}'</script>"}]

            def urls(self, base):
                return [LAB.rstrip("/"), LAB, LAB + "robots.txt", LAB + "sitemap.xml"]
        return Z()


@pytest.mark.parametrize("to, followed", [("/app/index", True), ("http://evil.example/", False), ("/logout", False)])
def test_spider_follows_a_script_redirect_inside_the_target_only(conn, tmp_path, to, followed):  # noqa: F811
    from test_scans import run
    z = RedirectZap(to)
    j = run(conn, tmp_path, z)
    starts = [c[1] for c in z.calls if c[0] == "spider"]
    assert j["state"] == "done" and starts == ([LAB, LAB + "app/index"] if followed else [LAB])
    log = " ".join(e["message"] for e in scans.events(conn, j["id"]))
    assert "covers little of it" in log and scans.json.loads(j["options_json"])["pages"] == 1


def test_default_port_is_the_same_site_in_every_scan_rule(conn, tmp_path, monkeypatch):  # noqa: F811
    """SR-18: "http://a.test:80/" and "http://a.test/" are one site for the context, excludes and login header."""
    from triage.engines.zap_engine import exclude_regex
    o = "http://a.test:80/"
    inc = re.compile("^" + scanguard.origin_regex(o) + "/.*$")
    assert inc.match("http://a.test/x") and inc.match("http://a.test:80/x")
    for bad in ("http://a.test:8080/x", "http://a.test.evil.example/x", "https://a.test/x", "http://aXtest/x"):
        assert not inc.match(bad), bad
    ex = re.compile(exclude_regex(o, "/admin"))
    assert ex.match("http://a.test/admin/users") and ex.match("http://a.test:80/admin") and not ex.match("http://a.test/shop")
    assert scans._excluded("http://a.test/admin/x", o, ("/admin",)) and not scans._excluded("http://a.test/shop", o, ("/admin",))
    s = "https://a.test:443/"
    assert re.match("^" + scanguard.origin_regex(s) + "/", "https://a.test/x") and scanguard.plain_origin(s) == "https://a.test/"
    assert scanguard.plain_origin(LAB) == LAB == scanguard.zap_base(LAB)          # other ports are written out, as before
    assert scanguard.origin_regex(LAB) == re.escape(LAB.rstrip("/"))
