"""Authorised scope (Option A), authenticated scans, standard profiles and compliance reports, technology
detection, PDF/CSV reports, retest comparison and repeat scans."""

import json
import re
import sqlite3
import zlib
from datetime import datetime, timedelta, timezone

import pytest

from triage import pdfdoc, reportpdf, scanauth, scancats, scanguard, scans, standards, techdetect
from triage.safety import SafetyError
from test_scans import LAB, FakeZap, _log, fake_builtin, res
from test_web import PW, _csrf, env, sign_in  # noqa: F401
from triage.web import auth

VM = "http://192.168.56.10:8080/"
SECRET = "S3cret-pass!word"


@pytest.fixture
def conn(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    yield c
    c.close()


def _scope(conn, url=VM, public=False, monkeypatch=None, addr="192.168.56.10"):
    if monkeypatch is not None:
        monkeypatch.setattr(scanguard, "resolve", res(addr))
    return scans.add_scope(conn, url, "admin", "my own lab VM (test)", public)


# ---- scope -----------------------------------------------------------------------------------------


def test_scope_guard_only_widens_for_listed_origins():
    sc = scanguard.Scope(frozenset({"192.168.56.10:8080"}))
    origin, _ = scanguard.check_target(VM + "x", res("192.168.56.10"), sc)
    assert origin == VM
    with pytest.raises(SafetyError, match="authorised scope"):
        scanguard.check_target("http://192.168.56.11:8080/", res("192.168.56.11"), sc)
    with pytest.raises(SafetyError):                       # private-only unless marked public
        scanguard.check_target(VM, res("8.8.8.8"), sc)
    pub = scanguard.Scope(frozenset({"scanme.example:80"}), frozenset({"scanme.example:80"}))
    scanguard.check_target("http://scanme.example/", res("45.33.32.156"), pub)
    for bad in ("169.254.169.254", "0.0.0.0", "224.0.0.1"):    # never, even for a public entry
        with pytest.raises(SafetyError):
            scanguard.check_target("http://scanme.example/", res(bad), pub)


def test_add_scope_needs_reason_resolves_and_revokes(conn, monkeypatch):
    monkeypatch.setattr(scanguard, "resolve", res("192.168.56.10"))
    with pytest.raises(scans.ScanRefused, match="who authorised"):
        scans.add_scope(conn, VM, "admin", "", False)
    with pytest.raises(scans.ScanRefused, match="already on the lab allowlist"):
        scans.add_scope(conn, LAB, "admin", "the lab", False)
    sid = scans.add_scope(conn, "192.168.56.10:8080", "admin", "my own VM", False)
    with pytest.raises(scans.ScanRefused, match="already in"):
        scans.add_scope(conn, VM, "admin", "again please", False)
    assert scans.load_scope(conn).authorised == frozenset({"192.168.56.10:8080"})
    monkeypatch.setattr(scanguard, "resolve", res("93.184.216.34"))
    with pytest.raises(scans.ScanRefused, match="public-address box"):
        scans.add_scope(conn, "http://public.example/", "admin", "a public site", False)
    scans.add_scope(conn, "http://public.example/", "admin", "written permission, ref SEC-1", True)
    assert "public.example:80" in scans.load_scope(conn).public_ok
    # a target on the scope can be requested, approved and scanned; after revoking, no new scan starts
    tid = scans.request_target(conn, "alice", VM)
    assert scans.target(conn, tid)["status"] == "pending" and scans.target(conn, tid)["is_lab"] == 1
    assert scans.decide_target(conn, tid, "admin", True) == "approved"
    jid = scans.create_job(conn, "alice", VM, "quick", True, resolver=res("192.168.56.10"))
    opts = json.loads(scans.job(conn, jid)["options_json"])
    assert opts["in_scope_by"] == "authorised scope" and opts["public"] is False
    scans._set(conn, jid, state="done", finished_at="2000-01-01T00:00:00+00:00")
    scans.revoke_scope(conn, sid, "admin")
    with pytest.raises(scans.ScanRefused, match="authorised scope"):
        scans.create_job(conn, "alice", VM, "quick", True, resolver=res("192.168.56.10"))
    with pytest.raises(scans.ScanRefused):
        scans.decide_target(conn, tid, "admin", True)


# ---- login settings --------------------------------------------------------------------------------


def _form(**kw):
    base = dict(login_url="/login.php", username_field="username", password_field="password", username="admin",
                password=SECRET, logged_in="Logout")
    base.update(kw)
    return scanauth.build(LAB, "form", **base)


def test_login_settings_are_checked():
    assert scanauth.build(LAB, "none") is None
    c = _form()
    assert c.config["login_url"] == LAB + "login.php" and c.secret == SECRET
    assert SECRET not in c.describe() and SECRET not in json.dumps(c.config)
    with pytest.raises(scanauth.CredentialError, match="own address"):
        _form(login_url="http://evil.example/login")
    with pytest.raises(scanauth.CredentialError, match="logged-in text"):
        _form(logged_in="")
    with pytest.raises(scanauth.CredentialError):
        _form(username_field="user name")
    with pytest.raises(scanauth.CredentialError, match="Password"):
        _form(password="")
    with pytest.raises(scanauth.CredentialError):
        scanauth.build(LAB, "header", header_name="Host", header_value="x")
    with pytest.raises(scanauth.CredentialError):
        scanauth.build(LAB, "header", header_name="Authorization", header_value="a\r\nX-Evil: 1")
    h = scanauth.build(LAB, "header", header_name="Authorization", header_value="Bearer abc.def")
    assert "Bearer" not in h.describe()
    assert h.redact("error: Bearer abc.def refused") == "error: [hidden] refused"


def test_secret_is_encrypted_at_rest_and_deleted_with_the_job(conn, tmp_path):
    jid = scans.create_job(conn, "admin", LAB, "quick", True, resolver=res("127.0.0.1"), cred=_form())
    raw = (tmp_path / "s.db").read_bytes()
    assert SECRET.encode() not in raw
    row = conn.execute("SELECT * FROM scan_credentials WHERE kind='job' AND ref_id=?", (jid,)).fetchone()
    assert row["secret"] and SECRET not in row["secret"]
    assert scanauth.load(conn, "job", jid).secret == SECRET
    opts = json.loads(scans.job(conn, jid)["options_json"])
    assert opts["login"]["username"] == "admin" and SECRET not in json.dumps(opts)
    scans.recover(conn)
    assert scanauth.load(conn, "job", jid) is None


class AuthZap(FakeZap):
    def __init__(self, fail_on=None, **kw):
        super().__init__(**kw)
        self.fail_on = fail_on

    def _c(self, *a):
        self.calls.append(a)
        if self.fail_on == a[0]:
            raise RuntimeError(f"ZAP said no to {a!r}")

    def set_auth_method(self, cid, m, params): self._c("auth_method", m, params)
    def set_logged_in_indicator(self, cid, rx): self._c("logged_in", rx)
    def set_logged_out_indicator(self, cid, rx): self._c("logged_out", rx)
    def new_user(self, cid, name): self._c("new_user", name); return "5"
    def set_user_credentials(self, cid, uid, params): self._c("creds", uid, params)
    def enable_user(self, cid, uid): self._c("enable", uid)
    def set_forced_user(self, cid, uid): self._c("forced", uid)
    def disable_forced_user(self): self._c("unforced")
    def add_csrf_token_name(self, n): self._c("csrf", n)
    def add_header_rule(self, d, h, v, rx): self._c("header_rule", d, h, v, rx)
    def remove_header_rule(self, d): self._c("remove_rule", d)
    def remove_context(self, n): self._c("remove_ctx", n)
    def exclude_from_context(self, n, rx): self._c("exclude", rx)
    def auth_stats(self, origin): return {"stats.auth.success": 3}
    def start_spider_as_user(self, url, cid, uid, subtree=True): self._c("spider_as", url, uid); return "1"
    def start_active_as_user(self, url, cid, uid, policy=None): self._c("active_as", url, uid, policy); return "2"

    def messages(self, base, start=0, count=20):
        return [{"requestHeader": "GET http://127.0.0.1:3000/ HTTP/1.1", "responseHeader":
                 "HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nX-Powered-By: Express\r\nSet-Cookie: PHPSESSID=1",
                 "responseBody": "<html ng-version=\"17.3.1\"><app-root></app-root></html>"},
                {"requestHeader": "GET http://evil.example/ HTTP/1.1", "responseHeader": "HTTP/1.1 200 OK\r\nServer: IIS/10",
                 "responseBody": ""}]


def _run(conn, tmp_path, zap, profile="full", **kw):
    jid = scans.create_job(conn, "admin", LAB, profile, True, resolver=res("127.0.0.1"), **kw)
    scans.execute(conn, jid, zap, tmp_path / "out", scans.Limits(poll_s=0), resolver=res("127.0.0.1"),
                  sleep=lambda s: None, builtin=fake_builtin())
    return scans.job(conn, jid)


def test_form_login_scan_runs_as_user_and_leaves_nothing_behind(conn, tmp_path):
    z = AuthZap()
    j = _run(conn, tmp_path, z, cred=_form(csrf_field="user_token"), excludes=("/admin",))
    assert j["state"] == "done", j["error"]
    names = [c[0] for c in z.calls]
    meth = next(c for c in z.calls if c[0] == "auth_method")
    assert meth[1] == "formBasedAuthentication" and "login.php" in meth[2] and SECRET not in meth[2]
    assert ("csrf", "user_token") in z.calls and ("logged_in", "Logout") in z.calls
    assert ("spider_as", LAB, "5") in z.calls and any(c[0] == "active_as" for c in z.calls)
    assert "spider" not in names and "active" not in names
    assert ("exclude", r"^http://127\.0\.0\.1:3000/admin.*$") in z.calls
    assert names.index("unforced") > names.index("active_as") and "remove_ctx" in names
    log = _log(conn, j["id"])
    assert SECRET not in log and "login set up" in log and "success 3" in log and "excluded paths /admin" in log
    assert scanauth.load(conn, "job", j["id"]) is None                    # deleted when the job ended
    tech = json.loads(j["tech_json"])
    got = {(t["name"], t["version"]) for t in tech}
    assert ("nginx", "1.25.3") in got and ("Angular", "17.3.1") in got and ("Express", "") in got
    assert not any("IIS" in t["name"] for t in tech)                      # other origins are ignored


def test_header_login_rule_is_limited_to_the_target_and_removed(conn, tmp_path):
    z = AuthZap()
    cred = scanauth.build(LAB, "header", header_name="Authorization", header_value="Bearer tok-123")
    j = _run(conn, tmp_path, z, profile="quick", cred=cred)
    rule = next(c for c in z.calls if c[0] == "header_rule")
    assert rule[2:4] == ("Authorization", "Bearer tok-123") and rule[4].startswith("^http://127\\.0\\.0\\.1:3000")
    assert ("remove_rule", rule[1]) in z.calls
    assert "tok-123" not in _log(conn, j["id"]) and ("spider", LAB) in z.calls


def test_zap_refusing_the_login_fails_the_job_without_leaking(conn, tmp_path):
    z = AuthZap(fail_on="creds")
    j = _run(conn, tmp_path, z, cred=_form())
    assert j["state"] == "failed" and "refused the login" in j["error"]
    assert SECRET not in j["error"] and SECRET not in _log(conn, j["id"])
    assert "remove_ctx" in [c[0] for c in z.calls]


def test_excludes_are_checked():
    assert scans.parse_excludes("admin, /checkout\n/a/b") == ("/admin", "/checkout", "/a/b")
    for bad in ("/a b", "/x?y=1", ",".join(f"/p{i}" for i in range(11))):
        with pytest.raises(scans.ScanRefused):
            scans.parse_excludes(bad)


# ---- standards -------------------------------------------------------------------------------------


def test_standards_load_and_make_profiles():
    stds = standards.load()
    assert {"owasp_top10_2025", "owasp_top10_2021", "owasp_api_top10_2023", "cwe_top25_2024", "pci_dss_4",
            "nist_800_53_r5", "owasp_asvs_4", "iso_27001_2022", "owasp_wstg_42"} <= set(stds)
    t25 = stds["owasp_top10_2025"]
    assert len(t25.items) == 10 and "sqli" in next(i for i in t25.items if i.id == "A05:2025").categories
    assert len(stds["cwe_top25_2024"].items) == 25
    p = scancats.plan("standard:pci_dss_4")
    assert p.kind == "standard" and p.sends_attacks and "sqli" in p.categories and "access_control" not in p.categories
    with pytest.raises(ValueError):
        scancats.plan("standard:nope")
    assert "standard:nist_800_53_r5" in scancats.startable_profiles()
    with pytest.raises(standards.StandardError, match="unknown categories"):
        standards.parse("version: 1\nstandards:\n  x: {title: X, version: '1', items: [{id: a, title: A, categories: [nope]}]}")


def test_coverage_states_never_claim_compliance():
    std = standards.get("owasp_top10_2025")
    rows = {r["id"]: r for r in standards.coverage(std, "quick", [
        {"category": "security_headers", "severity": "Medium", "name": "CSP missing"}])}
    assert rows["A02:2025"]["state"] == "issues found" and rows["A02:2025"]["severity"] == {"Medium": 1}
    assert rows["A05:2025"]["state"] == "not tested"           # Quick sends no injection attacks
    assert rows["A09:2025"]["state"] == "manual testing"
    full = {r["id"]: r for r in standards.coverage(std, "full", [])}
    assert full["A05:2025"]["state"] == "no issues found"
    assert "not a certification" in standards.DISCLAIMER and "compliant" not in standards.DISCLAIMER.replace("compliance", "")


# ---- technology detection, PDF writer ------------------------------------------------------------------


def test_technology_detection_reads_headers_cookies_and_markup():
    from types import SimpleNamespace as R
    out = techdetect.detect([R(url=LAB, headers=[("Server", "Apache/2.4.58 (Debian)"), ("X-Powered-By", "PHP/8.2.1"),
                                                ("Set-Cookie", "JSESSIONID=1; Path=/")],
                               body='<script src="/js/jquery-3.6.0.min.js"></script><meta name="generator" content="WordPress 6.4">')])
    got = {(t["name"], t["version"]) for t in out}
    assert {("Apache HTTP Server", "2.4.58"), ("PHP", "8.2.1"), ("jQuery", "3.6.0"), ("WordPress", "6.4"),
            ("Java (servlet container)", "")} <= got
    assert techdetect.detect([]) == []


def _pdf_text(b: bytes) -> str:
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", b, re.S):
        try:
            out.append(zlib.decompress(m.group(1)).decode("latin-1"))
        except zlib.error:
            pass
    return "\n".join(out)


def test_pdf_writer_makes_a_valid_multi_page_file():
    d = pdfdoc.PdfDoc("Report (with) \\ brackets")
    d.cover("Kicker", ["line"])
    d.table(["A", "B"], [[str(i), "x" * 300] for i in range(80)])
    b = d.to_bytes()
    assert b.startswith(b"%PDF-1.4") and b.rstrip().endswith(b"%%EOF")
    n = int(re.search(rb"/Count (\d+)", b).group(1))
    assert n > 2 and f"Page {n} of {n}" in _pdf_text(b)
    assert "\\(with\\)" in _pdf_text(b)                       # brackets are escaped
    xref = int(re.search(rb"startxref\n(\d+)", b).group(1))
    assert b[xref:xref + 4] == b"xref"
    assert pdfdoc.wrap("a " * 500, 100, 10) and all(pdfdoc.text_width(l, 10) <= 100 for l in pdfdoc.wrap("word " * 80, 100, 10))


# ---- reports from a finished scan ------------------------------------------------------------------


def _rep(conn, tmp_path):
    from triage import findingtriage, scanfindings, scanreport
    z = AuthZap()
    j = _run(conn, tmp_path, z, profile="quick")
    rows = scanfindings.for_job(conn, j["id"])
    return j, scanreport.build(j, rows, findingtriage.layered(conn, rows), scans.events(conn, j["id"]))


def test_pdf_csv_and_compliance_reports(conn, tmp_path):
    j, rep = _rep(conn, tmp_path)
    args = (rep, json.loads(j["options_json"]), json.loads(j["tech_json"]), "Quick", "admin")
    for fn in (reportpdf.executive_pdf, reportpdf.technical_pdf):
        b = fn(*args)
        assert b.startswith(b"%PDF") and "Content Security Policy" in _pdf_text(b)
    assert "nginx" in _pdf_text(reportpdf.technical_pdf(*args))
    csv = reportpdf.findings_csv(rep)
    assert csv.splitlines()[0].startswith("finding_id,severity") and "Content Security Policy" in csv
    comp = reportpdf.compliance(rep, standards.get("pci_dss_4"))
    assert comp["summary"]["issues found"] >= 1 and comp["disclaimer"] == standards.DISCLAIMER
    assert "6.2.4 a" in reportpdf.compliance_csv(comp)
    assert "not a certification" in _pdf_text(reportpdf.compliance_pdf(comp, "Quick", "admin"))


def test_retest_reads_a_comparison_as_new_fixed_still_open():
    from triage import compare
    from triage.scanfindings import ScanFinding
    a = [ScanFinding("zap", "1", "SQL injection", "sqli", LAB + "a", "High", "Medium", param="id", cwe=[89]),
         ScanFinding("zap", "2", "CSP missing", "security_headers", LAB, "Medium", "High", cwe=[693])]
    b = [ScanFinding("zap", "2", "CSP missing", "security_headers", LAB, "Medium", "High", cwe=[693]),
         ScanFinding("zap", "3", "XSS", "xss", LAB + "s", "High", "Medium", param="q", cwe=[79])]
    rt = reportpdf.retest(compare.compare(a, b, "Scan #1", "Scan #2"))
    assert [f["name"] for f in rt["fixed"]] == ["SQL injection"] and [f["name"] for f in rt["new"]] == ["XSS"]
    assert [f["name"] for f in rt["still_open"]] == ["CSP missing"]
    assert reportpdf.retest_pdf(rt, "admin").startswith(b"%PDF") and "fixed" in reportpdf.retest_csv(rt)


# ---- repeat scans ----------------------------------------------------------------------------------


def test_schedule_runs_when_due_and_carries_the_login(conn):
    tid = scans.request_target(conn, "alice", LAB)
    now = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)
    sid = scans.add_schedule(conn, "alice", tid, "quick", "daily", now - timedelta(minutes=1), _form())
    started = []
    lim = lambda: scans.Limits(cooldown_s=0)  # noqa: E731
    jids = scans.run_due(conn, lambda j, l: started.append(j), lim, now=now, resolver=res("127.0.0.1"))
    assert jids == started and len(jids) == 1
    j = scans.job(conn, jids[0])
    assert j["schedule_id"] == sid and j["target_id"] == tid and j["username"] == "alice"
    assert scanauth.load(conn, "job", j["id"]).secret == SECRET       # copied for this run
    s = scans.schedule(conn, sid)
    assert s["next_run"].startswith("2026-12-14T09:59") and s["last_job_id"] == j["id"]
    # another scan is running: the next due run waits instead of pausing
    later = now + timedelta(days=1)
    assert scans.run_due(conn, lambda j, l: None, lim, now=later, resolver=res("127.0.0.1")) == []
    s = scans.schedule(conn, sid)
    assert s["enabled"] == 1 and s["last_message"].startswith("waiting")
    # the target is rejected: the schedule pauses
    scans._set(conn, j["id"], state="done", finished_at="2000-01-01T00:00:00+00:00")
    scans.decide_target(conn, tid, "admin", False)
    scans.run_due(conn, lambda j, l: None, lim, now=later, resolver=res("127.0.0.1"))
    assert scans.schedule(conn, sid)["enabled"] == 0
    scans.delete_schedule(conn, sid)
    assert scanauth.load(conn, "schedule", sid) is None


def test_schedule_needs_an_approved_target(conn):
    tid = scans.request_target(conn, "alice", "http://example.com/")
    with pytest.raises(scans.ScanRefused, match="approved"):
        scans.add_schedule(conn, "alice", tid, "quick", "daily", datetime.now(timezone.utc))


# ---- web -------------------------------------------------------------------------------------------


@pytest.fixture
def web(env, tmp_path, monkeypatch):
    app, users, _ = env
    app.config.update(SCANS_DB=str(tmp_path / "s.db"), SCANS_DIR=str(tmp_path / "out"),
                      SCAN_ZAP_FACTORY=lambda: AuthZap(), SCAN_BUILTIN_FACTORY=fake_builtin,
                      SCAN_LIMITS=scans.Limits(poll_s=0, cooldown_s=0))
    monkeypatch.setattr(scanguard, "resolve", res("127.0.0.1"))
    uc = auth.connect(users)
    auth.create_user(uc, "alice", PW, "user", must_change=False)
    uc.close()
    admin, alice = app.test_client(), app.test_client()
    sign_in(admin, users)
    sign_in(alice, users, "alice")
    return app, users, admin, alice, tmp_path


def _post(c, path, **data):
    return c.post(path, data={"csrf": _csrf(c, "/scans"), **data})


def _wait(c, jid):
    import time
    for _ in range(200):
        if "Completed" in c.get(f"/scans/{jid}").get_data(as_text=True):
            return
        time.sleep(0.03)


def test_web_scope_login_scan_reports_and_compliance(web, monkeypatch):
    app, users, admin, alice, tmp = web
    assert _post(alice, "/targets/scope", origin=VM, authorisation="mine", confirm="yes").status_code == 403
    _post(admin, "/targets/scope", origin=VM, authorisation="my VM", confirm="")
    monkeypatch.setattr(scanguard, "resolve", res("192.168.56.10"))
    _post(admin, "/targets/scope", origin=VM, authorisation="my own VirtualBox VM", confirm="yes")
    page = admin.get("/targets").get_data(as_text=True)
    assert "192.168.56.10:8080" in page and "my own VirtualBox VM" in page
    monkeypatch.setattr(scanguard, "resolve", res("127.0.0.1"))
    r = _post(admin, "/scans/start", target=LAB, profile="standard:owasp_top10_2025", confirm="yes", login_method="form",
              login_url="/login", username_field="email", password_field="password", login_username="admin@x",
              login_password=SECRET, logged_in="Logout", excludes="/admin")
    assert r.status_code == 302 and "/scans/1" in r.headers["Location"], admin.get("/scans").get_data(as_text=True)[-3000:]
    _wait(admin, 1)
    page = admin.get("/scans/1").get_data(as_text=True)
    assert "form login at" in page and "admin@x" in page and SECRET not in page and "/admin" in page
    assert "Technologies detected" in page and "Executive summary (PDF)" in page
    for fmt, mime in (("pdf", "application/pdf"), ("exec_pdf", "application/pdf"), ("csv", "text/csv")):
        r = admin.get(f"/scans/1/report?fmt={fmt}")
        assert r.status_code == 200 and r.mimetype == mime
    r = admin.get("/scans/1/compliance")
    assert r.status_code == 200 and "A05:2025" in r.get_data(as_text=True) and "not a certification" in r.get_data(as_text=True)
    assert admin.get("/scans/1/compliance?std=nist_800_53_r5&fmt=pdf").mimetype == "application/pdf"
    assert admin.get("/scans/1/compliance?std=pci_dss_4&fmt=csv").status_code == 200
    assert alice.get("/scans/1/compliance").status_code == 404           # not hers
    db = (tmp / "s.db").read_bytes() + (tmp / "users.db").read_bytes()
    assert SECRET.encode() not in db
    with open(app.config["SCANS_DB"], "rb"):
        pass
    c = sqlite3.connect(app.config["SCANS_DB"])
    assert c.execute("SELECT COUNT(*) FROM scan_credentials").fetchone()[0] == 0
    c.close()
    # a second scan, then the retest report
    _post(admin, "/scans/start", target=LAB, profile="quick", confirm="yes")
    _wait(admin, 2)
    assert "Trend for this target" in admin.get("/scans/2").get_data(as_text=True)
    r = admin.get("/compare/retest?a=scan:1&b=scan:2&fmt=pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert alice.get("/compare/retest?a=scan:1&b=scan:2").status_code == 404


def test_web_users_can_schedule_quick_scans_of_their_targets(web):
    app, users, admin, alice, tmp = web
    _post(alice, "/targets/new", origin=LAB, authorised="yes")
    r = _post(alice, "/scans/start", target_id="1", profile="quick", confirm="yes", repeat="weekly")
    assert r.status_code == 302
    page = alice.get("/scans").get_data(as_text=True)
    assert "Repeat scans" in page and "weekly" in page
    assert _post(alice, "/scans/start", target_id="1", profile="full", confirm="yes", repeat="daily").status_code == 403
    assert _post(admin, "/schedules/1", action="pause").status_code == 302      # admins may manage any
    bob = app.test_client()
    uc = auth.connect(users)
    auth.create_user(uc, "bob", PW, "user", must_change=False)
    uc.close()
    sign_in(bob, users, "bob")
    assert _post(bob, "/schedules/1", action="delete").status_code == 404
    jids = app.config["SCHEDULER_TICK"]()
    assert jids == []                                                      # paused
    _post(alice, "/schedules/1", action="resume")
    assert len(app.config["SCHEDULER_TICK"]()) == 1


def test_evaluation_page_explains_itself(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users)
    page = c.get("/evaluation").get_data(as_text=True)
    assert "What is this page?" in page and "false-positive rate" in page


class LeakyZap(AuthZap):
    """ZAP attaches the login request (with the password in its body) to an alert, as it did live on DVWA."""
    def message(self, mid):
        return {"requestHeader": "POST http://127.0.0.1:3000/login.php HTTP/1.1\r\nAuthorization: Bearer tok-999",
                "requestBody": f"username=admin&password={SECRET.replace('!', '%21')}&Login=Login",
                "responseHeader": "HTTP/1.1 200 OK", "responseBody": f"<p>echo {SECRET}</p>"}

    def report(self):
        return {"site": [{"alerts": [{"pluginid": "10038", "alert": "x", "riskcode": "1", "confidence": "2",
                                      "instances": [{"uri": LAB + "login.php", "method": "POST", "param": "password",
                                                     "evidence": SECRET}], "count": "1"}]}]}


def test_login_secret_never_reaches_findings_or_report_files(conn, tmp_path):
    j = _run(conn, tmp_path, LeakyZap(), profile="quick", cred=_form())
    assert j["state"] == "done"
    files = b"".join(p.read_bytes() for p in (tmp_path / "out").iterdir()) + (tmp_path / "s.db").read_bytes()
    for form in (SECRET, SECRET.replace("!", "%21")):
        assert form.encode() not in files
    assert b"[hidden]" in files


def test_form_login_body_carries_the_csrf_and_extra_fields():
    z = AuthZap()
    c = _form(csrf_field="user_token", extra_fields="Login=Login")
    scanauth.configure_zap(z, c, LAB, "ctx", "1")
    params = next(x for x in z.calls if x[0] == "auth_method")[2]
    from urllib.parse import parse_qs
    body = parse_qs(parse_qs(params)["loginRequestData"][0])
    assert body == {"username": ["{%username%}"], "password": ["{%password%}"], "Login": ["Login"], "user_token": [scanauth.CSRF_PLACEHOLDER]}
    with pytest.raises(scanauth.CredentialError):
        _form(extra_fields="a b=1")


# ---- security review 2026-12-13 (SR-13 .. SR-17) -----------------------------------------------------


def test_sr13_stale_login_state_is_removed_from_zap_before_a_job(conn, tmp_path):
    class Stale(AuthZap):
        def header_rules(self): return ["Remove CSP", "triagelens-scan-1"]
    z = Stale()
    j = _run(conn, tmp_path, z, profile="quick")
    assert ("remove_rule", "triagelens-scan-1") in z.calls and ("remove_rule", "Remove CSP") not in z.calls
    assert ("unforced",) in z.calls and "interrupted earlier scan" in _log(conn, j["id"])


def test_sr14_schedule_pauses_when_the_owner_may_no_longer_scan(conn):
    tid = scans.request_target(conn, "alice", LAB)
    now = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)
    sid = scans.add_schedule(conn, "alice", tid, "full", "daily", now)
    started = scans.run_due(conn, lambda j, l: None, lambda: scans.Limits(cooldown_s=0), now=now, resolver=res("127.0.0.1"),
                            may_run=lambda owner, profile: "the account is disabled")
    s = scans.schedule(conn, sid)
    assert started == [] and s["enabled"] == 0 and "disabled" in s["last_message"]


def test_sr14_web_scheduler_checks_account_state(web):
    app, users, admin, alice, tmp = web
    _post(alice, "/targets/new", origin=LAB, authorised="yes")
    _post(alice, "/scans/start", target_id="1", profile="quick", confirm="yes", repeat="daily")
    uc = auth.connect(users)
    auth.set_active(uc, auth.get_user(uc, "alice"), False, "admin")
    uc.close()
    assert app.config["SCHEDULER_TICK"]() == []
    c = sqlite3.connect(app.config["SCANS_DB"])
    assert c.execute("SELECT enabled, last_message FROM scan_schedules").fetchone() == (0, "paused: the account is disabled")


def test_sr15_redaction_covers_short_secrets_fields_and_basic_auth():
    import base64
    c = scanauth.build(LAB, "form", login_url="/l", username_field="user", password_field="pw", username="bob",
                       password="ab", logged_in="Logout")
    out = c.redact('POST user=bob&pw=ab&x=1 | {"pw": "ab"} | ab | tab cab')
    assert "pw=[hidden]&" in out and '"pw": "[hidden]"' in out and " [hidden] | tab cab" in out
    b = scanauth.build(LAB, "basic", username="bob", password="hunter22")
    enc = base64.b64encode(b"bob:hunter22").decode()
    assert enc not in b.redact(f"Authorization: Basic {enc}")


def test_sr16_technology_patterns_stay_fast_on_hostile_markup():
    import time
    from types import SimpleNamespace as R
    body = "<meta " + "name='generator' " * 4000 + "x" * 100_000
    t = time.perf_counter()
    techdetect.detect([R(url=LAB, headers=[], body=body)])
    assert time.perf_counter() - t < 2.0


def test_sr17_scope_addresses_are_shown_to_admins_only(web, monkeypatch):
    app, users, admin, alice, tmp = web
    monkeypatch.setattr(scanguard, "resolve", res("192.168.56.10"))
    _post(admin, "/targets/scope", origin=VM, authorisation="my own VirtualBox VM", confirm="yes")
    _post(alice, "/targets/new", origin=LAB, authorised="yes")            # so alice gets the form, not the empty state
    for path in ("/scans/new", "/targets"):
        assert "192.168.56.10:8080" in admin.get(path).get_data(as_text=True), path
        page = alice.get(path).get_data(as_text=True)
        assert "192.168.56.10" not in page and "VirtualBox" not in page, path
