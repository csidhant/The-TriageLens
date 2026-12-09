"""Second review round (2026-12-09): dashboard host check, isolation headers, sign-in timing, scan memory
guard, `triage doctor`, the System health page and the theme choice."""

import pytest

from triage import doctor, scans
from triage.web import auth
from test_scans import LAB, res  # noqa: F401
from test_web import PW, _csrf, env, sign_in  # noqa: F401


# ---- SR-06 / SR-07: host names and headers ------------------------------------------------------

def test_dashboard_answers_only_to_local_host_names(env):
    app, _, _ = env
    c = app.test_client()
    for host in ("127.0.0.1:8000", "localhost:8000"):
        assert c.get("/login", headers={"Host": host}).status_code == 200
    for host in ("evil.example", "evil.example:8000", "127.0.0.1.evil.example", "192.168.1.5:8000"):
        r = c.get("/login", headers={"Host": host})
        assert r.status_code == 400 and r.mimetype == "text/plain", host


def test_extra_host_names_come_only_from_the_setting(env, monkeypatch):
    from triage import web
    monkeypatch.setenv("TRIAGE_ALLOWED_HOSTS", "triage.lab, Kali.local")
    assert web._trusted_hosts() == ["127.0.0.1", "localhost", "triage.lab", "kali.local"]


def test_isolation_headers(env):
    app, _, _ = env
    r = app.test_client().get("/login")
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert r.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "script-src" not in r.headers["Content-Security-Policy"]


# ---- SR-08: same work for every sign-in failure --------------------------------------------------

def test_locked_and_disabled_accounts_cost_a_password_hash(env, monkeypatch):
    _, users, _ = env
    conn = auth.connect(users)
    auth.create_user(conn, "carol", PW, "user", must_change=False)
    calls = []
    real = auth.check_password_hash
    monkeypatch.setattr(auth, "check_password_hash", lambda h, p: calls.append(1) or real(h, p))
    conn.execute("UPDATE users SET locked_until = 9e12 WHERE username = 'carol'")
    assert auth.check_password(conn, "carol", PW) == (None, "locked") and len(calls) == 1
    conn.execute("UPDATE users SET locked_until = 0, active = 0 WHERE username = 'carol'")
    assert auth.check_password(conn, "carol", PW) == (None, "disabled") and len(calls) == 2
    assert auth.check_password(conn, "nobody", PW) == (None, "unknown") and len(calls) == 3
    conn.close()


# ---- memory guard --------------------------------------------------------------------------------

@pytest.fixture
def sconn(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    yield c
    c.close()


def test_attacking_scans_need_free_memory(sconn):
    lim = scans.Limits(min_free_mb=1024)
    with pytest.raises(scans.ScanRefused, match="not enough free memory: 700 MB available, 1024 MB needed"):
        scans.create_job(sconn, "admin", LAB, "full", True, lim, resolver=res("127.0.0.1"), free_mb=lambda: 700)
    assert not sconn.execute("SELECT COUNT(*) FROM scan_jobs").fetchone()[0]            # nothing queued
    # Quick sends no attacks: half the limit is enough
    assert scans.create_job(sconn, "admin", LAB, "quick", True, lim, resolver=res("127.0.0.1"), free_mb=lambda: 700)


def test_unknown_memory_or_a_zero_limit_never_blocks(sconn):
    scans.create_job(sconn, "admin", LAB, "full", True, scans.Limits(), resolver=res("127.0.0.1"), free_mb=lambda: None)
    scans.check_memory(scans.scancats.plan("full"), scans.Limits(min_free_mb=0), lambda: 1)


def test_memory_limit_is_an_admin_setting_with_bounds(sconn):
    assert "min_free_mb" in scans.SETTINGS
    assert scans.save_setting(sconn, "min_free_mb", "2048", "admin") == 2048
    assert scans.load_limits(sconn).min_free_mb == 2048
    with pytest.raises(scans.ScanRefused):
        scans.save_setting(sconn, "min_free_mb", "99999", "admin")


# ---- doctor --------------------------------------------------------------------------------------

def _root(tmp_path, frozen_ok=True):
    for rel in doctor.FROZEN:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
    if frozen_ok:
        return tmp_path, {rel: doctor._sha256(tmp_path / rel) for rel in doctor.FROZEN}
    return tmp_path, dict(doctor.FROZEN)


def test_doctor_flags_changed_frozen_data_and_reads_databases_read_only(tmp_path, monkeypatch):
    root, want = _root(tmp_path, frozen_ok=False)
    monkeypatch.setattr(doctor, "FROZEN", want)
    sc = scans.connect(root / "data" / "scans.db")
    sc.close()
    before = (root / "data" / "scans.db").stat().st_mtime_ns
    checks = {c.name: c for c in doctor.check_databases(root)}
    assert checks["data/register.db"].status == doctor.FAIL and "git checkout" in checks["data/register.db"].fix
    assert checks["data/scans.db"].status == doctor.OK and checks["data/web_users.db"].status == doctor.OK
    assert (root / "data" / "scans.db").stat().st_mtime_ns == before
    root, want = _root(tmp_path, frozen_ok=True)
    monkeypatch.setattr(doctor, "FROZEN", want)
    assert all(c.status == doctor.OK for c in doctor.check_databases(root) if c.area == "Frozen study")


def test_doctor_resources_and_config(tmp_path, monkeypatch):
    low = doctor.check_resources(lambda: 3000, lambda: 400, lambda: 1, lambda p: 2.0)
    by = {c.name: c for c in low}
    assert by["Memory"].status == doctor.FAIL and "8 GB" in by["Memory"].fix
    assert by["Free memory"].status == doctor.WARN and by["CPU cores"].status == doctor.WARN
    assert by["Disk space"].status == doctor.WARN
    ok = doctor.check_resources(lambda: 12000, lambda: 6000, lambda: 4, lambda p: 40.0)
    assert all(c.status == doctor.OK for c in ok)
    monkeypatch.setenv("TRIAGE_SECRETS_FILE", str(tmp_path / "missing.env"))
    cfg = {c.name: c for c in doctor.check_config(tmp_path)}
    assert cfg["kali.env"].status == doctor.FAIL and cfg["Secrets file"].fix == "triage secrets-init"


def test_doctor_never_prints_secret_values(tmp_path, monkeypatch):
    p = tmp_path / "s.env"
    p.write_text("export TRIAGE_FLASK_SECRET=topsecretvalue123\n")
    p.chmod(0o600)
    monkeypatch.setenv("TRIAGE_SECRETS_FILE", str(p))
    out = doctor.render(doctor.check_config(tmp_path))
    assert "topsecretvalue123" not in out and "missing: TRIAGE_TOTP_KEY" in out


def test_doctor_services_use_the_given_probes(monkeypatch):
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:3000,127.0.0.1:4280,example.com:80")
    checks = doctor.check_services(port_open=lambda h, p: p == 3000, model_up=lambda: False, zap_up=lambda: True,
                                   docker_ok=lambda: True)
    by = {c.name: c for c in checks}
    assert by["127.0.0.1:3000"].status == doctor.OK and by["127.0.0.1:4280"].fix == "make dvwa-up"
    assert "example.com:80" not in by                                  # never probes a non-local name
    assert by["Local AI model"].status == doctor.WARN and by["ZAP API (127.0.0.1:8090)"].status == doctor.OK
    assert doctor.summary(checks) == "ready, with 2 warning(s)"


# ---- dashboard: health page and theme ------------------------------------------------------------

def test_health_page_for_admins(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")
    page = c.get("/admin/health").get_data(as_text=True)
    assert "System health" in page and "Frozen study" in page and "Result:" in page


def test_theme_choice_is_validated_and_needs_csrf(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")
    assert 'data-theme="system"' in c.get("/account").get_data(as_text=True)
    assert c.post("/account/theme", data={"theme": "dark"}).status_code == 400         # no CSRF token
    tok = _csrf(c, "/account")
    r = c.post("/account/theme", data={"csrf": tok, "theme": "dark"})
    assert r.status_code == 302 and "triage_theme=dark" in r.headers["Set-Cookie"] and "HttpOnly" in r.headers["Set-Cookie"]
    assert 'data-theme="dark"' in c.get("/account").get_data(as_text=True)
    c.set_cookie("triage_theme", '"><script>x</script>')
    page = c.get("/account").get_data(as_text=True)
    assert 'data-theme="system"' in page and "<script>x" not in page


def test_home_shows_getting_started_until_the_first_decision(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")
    page = c.get("/home").get_data(as_text=True)
    assert "Getting started" in page and "never the internet" in page


# ---- AJAX spider: one browser, and one missed status reply is not a failed scan ---------------------

def test_ajax_spider_opens_one_browser_and_status_survives_a_missed_reply():
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from triage import zapapi
    seen, misses = [], {"n": 1}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            if self.path.startswith("/JSON/ajaxSpider/view/status/") and misses["n"]:
                misses["n"] -= 1                     # first status call: no answer in time
                self.send_response(500)
                self.end_headers()
                return
            body = {"/JSON/ajaxSpider/view/status/": {"status": "running"}}.get(self.path.split("?")[0], {"Result": "OK"})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        z = zapapi.ZapClient(f"http://127.0.0.1:{srv.server_port}", "KEY", timeout_s=2)
        z.start_ajax("http://127.0.0.1:3000/", "c1", 3)
        assert any(p.startswith("/JSON/ajaxSpider/action/setOptionNumberOfBrowsers/?Integer=1") for p in seen)
        assert z.ajax_running() is True                                   # retried after the missed reply
        misses["n"] = 5
        with pytest.raises(zapapi.ZapError):                              # but a ZAP that stays silent still fails
            z.ajax_running()
    finally:
        srv.shutdown()


# ---- sidebar theme switch and the detection-run preflight ----------------------------------------

def test_sidebar_theme_switch_returns_to_the_page_and_never_off_site(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")
    page = c.get("/scans").get_data(as_text=True)
    assert 'class="themes"' in page and 'name="next" value="/scans"' in page
    tok = _csrf(c, "/scans")
    r = c.post("/account/theme", data={"csrf": tok, "theme": "light", "next": "/scans"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/scans")
    for evil in ("https://evil.example/", "//evil.example/x", "/\\evil.example", "javascript:alert(1)", "/x:y"):
        r = c.post("/account/theme", data={"csrf": tok, "theme": "dark", "next": evil})
        assert r.status_code == 302 and r.headers["Location"].endswith("/account"), evil


def test_detection_run_refused_before_start_when_the_benchmark_is_down(env, tmp_path, monkeypatch):
    from triage import doctor
    from triage.evalv2 import store
    app, users, _ = env
    app.config.update(EVAL_DB=str(tmp_path / "e.db"))
    monkeypatch.setattr(doctor, "_port_open", lambda *a, **k: False)
    monkeypatch.setattr(doctor, "_probe", lambda fn: False)
    c = app.test_client()
    sign_in(c, users, "admin")
    r = c.post("/evaluation/run", data={"csrf": _csrf(c, "/evaluation"), "spec": "benchmark-1.2-s200-v1"}, follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "Not started:" in page and "make bench-up" in page and "make zap-up" in page
    assert store.connect(tmp_path / "e.db").execute("SELECT COUNT(*) FROM eval_groups").fetchone()[0] == 0
