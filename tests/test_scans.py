"""Dashboard scans: target guard, queue rules, runner (fake ZAP), and the web routes."""

import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from triage import scanguard, scans, zapapi
from triage.safety import SafetyError

LAB = "http://127.0.0.1:3000/"


def res(*addrs):
    return lambda host, port: frozenset(addrs)


# ---- guard -------------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "http://example.com/", "http://127.0.0.1:3001/", "http://user:pw@127.0.0.1:3000/", "ftp://127.0.0.1:3000/",
    "http://127.0.0.1:3000/?a=1", "http://127.0.0.1:3000/ x", "", "http://169.254.169.254/", "file:///etc/passwd",
    "http://127.0.0.1:3000/#x", "http://[::1]:3000/",
])
def test_guard_refuses_bad_targets(url):
    with pytest.raises(SafetyError):
        scanguard.check_target(url, res("127.0.0.1"))


def test_guard_accepts_lab_and_normalises():
    origin, addrs = scanguard.check_target("http://127.0.0.1:3000/rest/x", res("127.0.0.1"))
    assert origin == LAB and addrs == frozenset({"127.0.0.1"})


@pytest.mark.parametrize("bad", ["8.8.8.8", "169.254.169.254", "0.0.0.0", "224.0.0.1", "93.184.216.34"])
def test_guard_refuses_public_or_metadata_resolution(bad):
    with pytest.raises(SafetyError):
        scanguard.check_target("http://localhost:3000/", res("127.0.0.1", bad))


def test_guard_private_range_allowed_and_rebinding_detected():
    scanguard.check_addresses(frozenset({"192.168.56.10"}), "lab")
    with pytest.raises(SafetyError, match="rebinding"):
        scanguard.recheck(LAB, frozenset({"127.0.0.1"}), res("192.168.56.10"))
    with pytest.raises(SafetyError):
        scanguard.recheck(LAB, frozenset({"127.0.0.1"}), res("8.8.8.8"))
    scanguard.recheck(LAB, frozenset({"127.0.0.1"}), res("127.0.0.1"))


def test_scope_filter():
    assert scanguard.in_scope("http://127.0.0.1:3000/a?b=1", LAB)
    assert not scanguard.in_scope("http://127.0.0.1:3001/a", LAB)
    assert not scanguard.in_scope("http://evil.example/a", LAB)
    assert not scanguard.in_scope("garbage", LAB)


def test_zap_client_must_be_loopback():
    zapapi.ZapClient("http://127.0.0.1:8090")
    with pytest.raises(SafetyError):
        zapapi.ZapClient("http://10.0.0.5:8090")


# ---- queue rules -------------------------------------------------------------------------------


@pytest.fixture
def conn(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    yield c
    c.close()


def make(conn, user="admin", confirmed=True, profile="quick", **kw):
    return scans.create_job(conn, user, LAB, profile, confirmed, resolver=res("127.0.0.1"), **kw)


def test_must_confirm_and_pick_known_profile(conn):
    with pytest.raises(scans.ScanRefused):
        make(conn, confirmed=False)
    for bad in ("nuke", "passive", "module:xss", "specific:nope", "specific:access_control", "custom:xss",
                "custom:xss,sqli", "specific:sqli,xss"):
        with pytest.raises(scans.ScanRefused):
            make(conn, profile=bad)                      # legacy keys, unknown, manual-only, unsorted, wrong arity
    with pytest.raises(scans.ScanRefused):
        scans.create_job(conn, "a", "http://example.com/", "quick", True, resolver=res("127.0.0.1"))


def test_one_at_a_time_hourly_limit_and_cooldown(conn):
    lim = scans.Limits(max_per_user_per_hour=2, cooldown_s=60)
    j1 = make(conn, limits=lim)
    with pytest.raises(scans.ScanRefused, match="already running"):
        make(conn, limits=lim)
    scans._set(conn, j1, state="done", finished_at=scans._now())
    with pytest.raises(scans.ScanRefused, match="cool-down"):
        make(conn, limits=lim)
    later = datetime.now(timezone.utc) + timedelta(seconds=120)
    scans._set(conn, j1, finished_at=(later - timedelta(seconds=100)).isoformat(timespec="seconds"))
    j2 = make(conn, limits=lim, now=later)
    scans._set(conn, j2, state="done", finished_at=(later - timedelta(seconds=100)).isoformat(timespec="seconds"))
    with pytest.raises(scans.ScanRefused, match="limit reached"):
        make(conn, limits=lim, now=later + timedelta(seconds=200))


def test_recover_marks_interrupted(conn):
    j = make(conn)
    assert scans.recover(conn) == 1
    assert scans.job(conn, j)["state"] == "failed"


# ---- runner (fake ZAP, fake built-in HTTP) --------------------------------------------------------


def report(*uris):
    insts = [{"uri": u, "method": "GET", "param": "", "evidence": "x"} for u in uris]
    return {"site": [{"alerts": [{"pluginid": "10038", "alert": "CSP missing", "riskcode": "2", "confidence": "3",
                                  "cweid": "693", "desc": "<p>d</p>", "instances": insts, "count": str(len(insts))}]}]}


class FakeZap:
    active_ids = (40018, 40012, 6)
    passive_ids = (10020, 10038, 10010)

    def __init__(self, rep=None, spider_steps=(50, 100), active_steps=(40, 100), alerts=None):
        self.rep = rep or report(LAB + "a", "http://evil.example/b")
        self.sp, self.ac = list(spider_steps), list(active_steps)
        self.calls = []
        self.on_poll = None
        self._alerts = alerts if alerts is not None else [
            {"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium", "confidence": "High",
             "url": LAB + "a", "param": "", "evidence": "", "cweid": "693", "solution": "<p>Set a CSP.</p>", "messageId": "7"},
            {"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium", "confidence": "High",
             "url": "http://evil.example/b", "param": "", "evidence": "", "cweid": "693", "messageId": "8"}]

    def version(self): return "2.17.0"
    def new_session(self): self.calls.append(("session",))
    def limit_load(self, n, delay_ms=0):
        self.calls.append(("threads", n))
        if delay_ms:
            self.calls.append(("delay", delay_ms))
    def spider_get_forms_only(self): self.calls.append(("get_forms_only",))
    def new_context(self, name, origin, excludes=()): self.calls.append(("ctx", origin, tuple(excludes))); return "1"
    def start_spider(self, url, ctx, subtree=True): self.calls.append(("spider", url)); return "1"
    def start_active(self, url, policy=None, context_id=None): self.calls.append(("active", url, policy)); return "2"
    def start_ajax(self, url, ctx, minutes): self.calls.append(("ajax", url, minutes))
    def ajax_running(self): return False
    def stop_ajax(self): self.calls.append(("stop_ajax",))
    def stop_spider(self, sid): self.calls.append(("stop_spider",))
    def stop_active(self, sid): self.calls.append(("stop_active",))
    def passive_remaining(self): return 0
    def active_rule_ids(self): return set(self.active_ids)
    def passive_rule_ids(self): return set(self.passive_ids)
    def make_policy(self, name, ids): self.calls.append(("policy", name, tuple(ids)))
    def remove_policy(self, name): self.calls.append(("remove_policy", name))
    def only_passive(self, ids): self.calls.append(("only_passive", tuple(ids)))
    def restore_passive(self): self.calls.append(("restore_passive",))
    def urls(self, base): return [LAB, LAB + "ftp/legal.md", "http://evil.example/x"]
    def alerts(self, base, start=0, count=500): return list(self._alerts)[start:start + count]
    def message(self, mid):
        return {"requestHeader": "GET /a HTTP/1.1\r\nCookie: token=SECRET", "requestBody": "",
                "responseHeader": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRET; Path=/", "responseBody": "<html>hi</html>"}
    def report(self): return self.rep

    def spider_status(self, sid):
        if self.on_poll: self.on_poll()
        return self.sp.pop(0) if len(self.sp) > 1 else self.sp[0]

    def active_status(self, sid):
        return self.ac.pop(0) if len(self.ac) > 1 else self.ac[0]


def fake_builtin(pages=None):
    from triage.engines.builtin_engine import BuiltinEngine, Response
    seen = []

    def fetch(target, method, url, headers=None):
        seen.append((method, url, dict(headers or {})))
        body, hdrs = (pages or {}).get(url, ("<html>ok</html>", [("Content-Type", "text/html")]))
        return Response(url, 200, "OK", list(hdrs), body, f"{method} {url}")
    eng = BuiltinEngine(fetch=fetch, tls=lambda t: {"version": None})
    eng.seen = seen
    return eng


def run(conn, tmp_path, zap, profile="quick", builtin=None, **kw):
    j = make(conn, profile=profile)
    scans.execute(conn, j, zap, tmp_path / "out", scans.Limits(poll_s=0), resolver=res("127.0.0.1"), sleep=lambda s: None,
                  builtin=builtin or fake_builtin(), **kw)
    return scans.job(conn, j)


def _log(conn, jid):
    return " | ".join(e["message"] for e in reversed(scans.events(conn, jid)))


def test_quick_scan_runs_spider_passive_and_builtin_but_never_active(conn, tmp_path):
    from triage import scanfindings
    z, b = FakeZap(), fake_builtin()
    j = run(conn, tmp_path, z, builtin=b)
    assert j["state"] == "done" and j["progress"] == 100
    assert not any(c[0] in ("active", "policy", "ajax") for c in z.calls)
    assert z.calls[:3] == [("session",), ("threads", 2), ("get_forms_only",)]          # fresh session, low load, GET forms
    ctx = next(c for c in z.calls if c[0] == "ctx")
    assert ctx[1] == LAB and any("logout" in rx for rx in ctx[2]) and any("setup" in rx for rx in ctx[2])
    data = json.loads(open(j["report_path"]).read())                              # ZAP report file kept for import-zap
    assert all("evil.example" not in i["uri"] for s in data["site"] for a in s["alerts"] for i in a["instances"])
    rows = scanfindings.to_json(scanfindings.for_job(conn, j["id"]))
    zap_rows = [r for r in rows if r["engine"] == "zap"]
    assert len(zap_rows) == 1 and zap_rows[0]["url"] == LAB + "a"                   # off-origin alert dropped
    f = zap_rows[0]
    assert (f["method"], f["category"], f["mode"], f["severity"], f["confidence"]) == ("zap:10038", "security_headers", "automated", "Medium", "High")
    assert f["owasp_top10"] == ["A02:2025", "A06:2025"] and f["remediation"] == "Set a CSP."
    assert "SECRET" not in f["evidence_request"] + f["evidence_response"] and "sid=[redacted]" in f["evidence_response"]
    assert {r["engine"] for r in rows} == {"zap", "builtin"}
    assert j["alerts"] == len(rows) and sum(json.loads(j["risk_json"]).values()) == len(rows)
    assert all(m == "GET" for m, _, _ in b.seen) and not any("evil.example" in u for _, u, _ in b.seen)
    assert (tmp_path / "out" / f"scan-{j['id']}.findings.json").exists()


def test_full_scan_runs_ajax_spider_and_default_active_policy(conn, tmp_path):
    z = FakeZap()
    j = run(conn, tmp_path, z, profile="full")
    assert j["state"] == "done"
    assert ("ajax", LAB, 3) in z.calls and ("active", LAB, None) in z.calls and not any(c[0] == "policy" for c in z.calls)


def test_specific_sqli_runs_only_sqli_rules_and_cleans_up(conn, tmp_path):
    """Module 3 'done when': a Specific SQL injection scan runs only the SQLi rules, visible in the scan log."""
    z, b = FakeZap(), fake_builtin()
    j = run(conn, tmp_path, z, profile="specific:sqli", builtin=b)
    assert j["state"] == "done"
    pol = [c for c in z.calls if c[0] == "policy"]
    assert len(pol) == 1 and pol[0][2] == (40018,)                             # only the SQLi rule this ZAP has
    assert ("active", LAB, pol[0][1]) in z.calls
    assert ("only_passive", ()) in z.calls                                     # sqli has no passive rules: all off
    assert ("remove_policy", pol[0][1]) in z.calls and ("restore_passive",) in z.calls
    log = _log(conn, j["id"])
    assert "active rules limited to [40018]" in log and "no active rule IDs [40019, 40020, 40021, 40022, 40027]" in log
    assert not b.seen                                                          # sqli has no built-in checks


def test_custom_scan_unions_categories(conn, tmp_path):
    z = FakeZap()
    j = run(conn, tmp_path, z, profile="custom:cookies,xss")
    assert j["state"] == "done"
    assert [c for c in z.calls if c[0] == "policy"][0][2] == (40012,)
    assert ("only_passive", (10010,)) in z.calls


def test_passive_only_category_never_runs_active(conn, tmp_path):
    z = FakeZap()
    j = run(conn, tmp_path, z, profile="specific:security_headers")
    assert j["state"] == "done" and not any(c[0] in ("active", "policy") for c in z.calls)
    assert ("only_passive", (10020, 10038)) in z.calls and ("restore_passive",) in z.calls


def test_category_with_no_matching_rules_fails_cleanly(conn, tmp_path):
    z = FakeZap()
    z.active_ids = ()
    j = run(conn, tmp_path, z, profile="specific:sqli")
    assert j["state"] == "failed" and "none of this profile's rules" in j["error"]
    assert not any(c[0] == "active" for c in z.calls) and ("restore_passive",) in z.calls


def test_category_with_missing_zap_rules_still_runs_its_builtin_check(conn, tmp_path):
    z, b = FakeZap(), fake_builtin()
    z.active_ids = ()
    j = run(conn, tmp_path, z, profile="specific:open_redirect", builtin=b)
    assert j["state"] == "done" and not any(c[0] == "active" for c in z.calls)
    assert "no active scan" in _log(conn, j["id"])


def test_stop_request_ends_scan_and_keeps_partial_report(conn, tmp_path):
    z, b = FakeZap(spider_steps=(10, 10, 10)), fake_builtin()
    j = make(conn, profile="full")
    z.on_poll = lambda: scans.request_stop(conn, j)
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0), resolver=res("127.0.0.1"), sleep=lambda s: None, builtin=b)
    row = scans.job(conn, j)
    assert row["state"] == "stopped" and ("stop_spider",) in z.calls and not any(c[0] == "active" for c in z.calls)
    assert row["report_path"] and not b.seen                                   # built-in checks skipped after a stop


def test_time_limit_stops_phase(conn, tmp_path):
    z = FakeZap(spider_steps=(5,))
    t = iter(range(0, 100000, 1000))
    j = make(conn)
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0, spider_max_s=10, max_job_s=10**9), resolver=res("127.0.0.1"),
                  sleep=lambda s: None, clock=lambda: next(t), builtin=fake_builtin())
    assert ("stop_spider",) in z.calls and scans.job(conn, j)["state"] == "done"


def test_whole_job_time_limit_stops_the_scan(conn, tmp_path):
    z = FakeZap(spider_steps=(5,))
    t = iter(range(0, 10**7, 100))
    j = make(conn, profile="full")
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0, spider_max_s=10**6, max_job_s=1000),
                  resolver=res("127.0.0.1"), sleep=lambda s: None, clock=lambda: next(t), builtin=fake_builtin())
    row = scans.job(conn, j)
    assert row["state"] == "stopped" and ("stop_spider",) in z.calls and not any(c[0] == "active" for c in z.calls)
    assert "whole scan hit its time limit (1000 s)" in _log(conn, j) and row["report_path"]


def test_request_delay_reaches_zap(conn, tmp_path):
    z = FakeZap()
    j = make(conn)
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0, delay_ms=200, threads=1), resolver=res("127.0.0.1"),
                  sleep=lambda s: None, builtin=fake_builtin())
    assert ("threads", 1) in z.calls and ("delay", 200) in z.calls
    assert "1 threads per host, 200 ms" in _log(conn, j)


def test_daily_quota(conn):
    lim = scans.Limits(max_per_user_per_hour=99, max_per_user_per_day=2, cooldown_s=0)
    base = datetime.now(timezone.utc)
    for hours in (0, 3):
        jid = make(conn, limits=lim, now=base + timedelta(hours=hours))
        scans._set(conn, jid, state="done", finished_at=(base + timedelta(hours=hours)).isoformat(timespec="seconds"))
    with pytest.raises(scans.ScanRefused, match="daily quota"):
        make(conn, limits=lim, now=base + timedelta(hours=5))
    assert make(conn, limits=lim, now=base + timedelta(hours=25))               # the first one has aged out


def test_settings_are_bounded_and_loaded(conn):
    assert scans.load_limits(conn).max_per_user_per_day == 20
    assert scans.save_setting(conn, "delay_ms", "250", "admin") == 250
    assert scans.load_limits(conn).delay_ms == 250
    for key, raw in (("threads", "50"), ("threads", "-1"), ("max_job_s", "1e9"), ("cooldown_s", "abc"), ("poll_s", "1")):
        with pytest.raises(scans.ScanRefused):
            scans.save_setting(conn, key, raw, "admin")
    conn.execute("INSERT OR REPLACE INTO scan_settings (key, value) VALUES ('threads', 999)")   # tampered row is clamped
    assert scans.load_limits(conn).threads == 5


def test_rebinding_before_scan_fails_the_job_without_touching_zap(conn, tmp_path):
    z = FakeZap()
    j = make(conn)
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0), resolver=res("8.8.8.8"), sleep=lambda s: None,
                  builtin=fake_builtin())
    row = scans.job(conn, j)
    assert row["state"] == "failed" and "safety check" in row["error"] and z.calls == []


def test_rebinding_between_phases_stops_the_job(conn, tmp_path):
    z = FakeZap()
    answers = iter([{"127.0.0.1"}] * 2 + [{"8.8.8.8"}] * 10)
    j = make(conn, profile="full")
    scans.execute(conn, j, z, tmp_path / "out", scans.Limits(poll_s=0), resolver=lambda h, p: frozenset(next(answers)),
                  sleep=lambda s: None, builtin=fake_builtin())
    row = scans.job(conn, j)
    assert row["state"] == "failed" and "8.8.8.8" in row["error"] and not any(c[0] == "active" for c in z.calls)


def test_zap_down_is_recorded_not_raised(conn, tmp_path):
    class Down(FakeZap):
        def version(self): raise zapapi.ZapError("connection refused")
    j = run(conn, tmp_path, Down())
    assert j["state"] == "failed" and "connection refused" in j["error"]


# ---- AI-Assisted ---------------------------------------------------------------------------------


class FakeLLM:
    def __init__(self, content):
        self.content, self.prompts = content, []

    def chat(self, model, system, user, **kw):
        from triage.llm import LLMResult
        self.prompts.append((system, user, kw))
        return LLMResult(model, self.content, 0.1, None, None)


def test_ai_assisted_stores_valid_proposals_only_and_runs_nothing(conn, tmp_path):
    from triage import scanadvisor
    llm = FakeLLM('<think>x</think>{"proposals": [{"category": "xss", "reason": "CSP is missing on /a."}, '
                  '{"category": "rm_rf", "reason": "bad"}, {"category": "security_headers", "reason": "passive only"}, '
                  '{"category": "xss", "reason": "duplicate"}, {"category": "sqli", "reason": ""}]}')
    z = FakeZap()
    j = run(conn, tmp_path, z, profile="ai", advisor_client=llm)
    assert j["state"] == "done" and not any(c[0] in ("active", "policy") for c in z.calls)
    props = scanadvisor.for_job(conn, j["id"])
    assert [(p["category"], p["status"], p["prompt_version"]) for p in props] == [("xss", "pending", "advisor-1.0")]
    system, user, kw = llm.prompts[0]
    assert "Content Security Policy" in user and "SECRET" not in user and "<html>" not in user   # names and paths only
    assert kw.get("json_mode") is False and "nothing runs until an administrator approves" in _log(conn, j["id"])


def test_ai_assisted_survives_model_outage(conn, tmp_path):
    class Down:
        def chat(self, *a, **k): raise OSError("no route to host")
    j = run(conn, tmp_path, FakeZap(), profile="ai", advisor_client=Down())
    assert j["state"] == "done" and j["error"] is None and "AI advisor unavailable" in _log(conn, j["id"])


def test_old_jobs_with_first_build_profiles_still_display():
    from triage import scancats
    assert scancats.profile_label("passive").startswith("Passive") and "first build" in scancats.profile_label("module:xss")


# ---- web ---------------------------------------------------------------------------------------

from test_web import PW, _csrf, env, sign_in  # noqa: E402,F401
from triage.web import auth  # noqa: E402


def _post(c, path, **data):
    return c.post(path, data={"csrf": _csrf(c, "/scans"), **data})


def test_scan_routes_roles_audit_and_flow(env, tmp_path):
    app, users, _ = env
    app.config["SCANS_DB"] = str(tmp_path / "s.db")
    app.config["SCANS_DIR"] = str(tmp_path / "out")
    app.config["SCAN_ZAP_FACTORY"] = lambda: FakeZap()
    app.config["SCAN_BUILTIN_FACTORY"] = fake_builtin
    app.config["SCAN_LIMITS"] = scans.Limits(poll_s=0, cooldown_s=0)
    c = app.test_client()
    assert c.get("/scans").status_code == 302
    sign_in(c, users)
    page = c.get("/scans/new").get_data(as_text=True)
    assert "Only targets in scope" in page and "New scan" in page
    r = _post(c, "/scans/start", target="http://example.com/", profile="quick", confirm="yes")
    assert r.status_code == 302
    assert "not on the lab allowlist" in c.get("/scans").get_data(as_text=True)
    r = _post(c, "/scans/start", target=LAB, profile="quick")
    assert "tick the box" in c.get("/scans").get_data(as_text=True)
    assert c.post("/scans/start", data={"target": LAB}).status_code == 400   # no CSRF token
    import triage.scanguard as g
    real = g.resolve
    g.resolve = res("127.0.0.1")
    try:
        r = _post(c, "/scans/start", target=LAB, profile="quick", confirm="yes")
    finally:
        g.resolve = real
    assert r.status_code == 302 and "/scans/1" in r.headers["Location"]
    for _ in range(100):
        d = c.get("/scans/1").get_data(as_text=True)
        if "Completed" in d:
            break
        time.sleep(0.05)
    assert "Completed" in d and "never part of the frozen study" in d
    assert scans.job(scans.connect(tmp_path / "s.db"), 1)["error"] is None
    uc = auth.connect(users)
    events = [e["event"] for e in auth.recent_audit(uc)]
    assert {"scan_refused", "scan_start"} <= set(events)
    assert c.get("/scans/999").status_code == 404


# ---- targets and roles (Module 2) --------------------------------------------------------------


def test_lab_target_approved_at_once_other_targets_stay_pending(conn):
    lab = scans.request_target(conn, "v", "http://127.0.0.1:3000", "Juice Shop")
    t = scans.target(conn, lab)
    assert (t["origin"], t["status"], t["is_lab"], t["decided_by"]) == (LAB, "approved", 1, scans.ALLOWLIST_DECIDER)
    assert scans.request_target(conn, "v", LAB) == lab                       # same request is reused
    for bad in ("http://8.8.8.8/", "http://169.254.169.254/latest/meta-data", "http://example.com/"):
        tid = scans.request_target(conn, "v", bad.split("/latest")[0])
        assert scans.target(conn, tid)["status"] == "pending"
        with pytest.raises(scans.ScanRefused, match="not on the lab allowlist"):
            scans.decide_target(conn, tid, "admin", approve=True)          # approval cannot widen scope
        assert scans.target(conn, tid)["status"] == "pending"
    assert scans.decide_target(conn, tid, "admin", approve=False) == "rejected"
    with pytest.raises(scans.ScanRefused):
        scans.request_target(conn, "v", "http://u:p@127.0.0.1:3000/")
    assert [r["id"] for r in scans.targets(conn, owner="v", status="approved")] == [lab]
    assert scans.target(conn, lab, owner="someone-else") is None


def test_target_approvable_only_once_on_allowlist(conn, monkeypatch):
    tid = scans.request_target(conn, "v", "http://10.0.0.7:8080/")
    with pytest.raises(scans.ScanRefused):
        scans.decide_target(conn, tid, "admin", approve=True)
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:3000,10.0.0.7:8080")
    assert scans.decide_target(conn, tid, "admin", approve=True) == "approved"
    assert scans.target(conn, tid)["decided_by"] == "admin"


def test_old_scans_db_gains_targets_table(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    old = sqlite3.connect(p)
    old.executescript(scans.SCHEMA)
    old.execute("INSERT INTO scan_jobs (created_at, username, origin, profile, state) VALUES ('2026-11-01T00:00:00+00:00', 'a', ?, 'passive', 'done')", (LAB,))
    old.execute("PRAGMA user_version = 2")
    old.commit()
    old.close()
    c = scans.connect(p)
    assert c.execute("SELECT target_id FROM scan_jobs").fetchone()[0] is None
    assert scans.request_target(c, "a", LAB) == 1
    c.close()


def _viewer_app(env, tmp_path):
    app, users, _ = env
    app.config["SCANS_DB"] = str(tmp_path / "s.db")
    app.config["SCANS_DIR"] = str(tmp_path / "out")
    app.config["SCAN_ZAP_FACTORY"] = lambda: FakeZap()
    app.config["SCAN_BUILTIN_FACTORY"] = fake_builtin
    app.config["SCAN_LIMITS"] = scans.Limits(poll_s=0, cooldown_s=0)
    uc = auth.connect(users)
    for name in ("viewer", "other"):
        auth.create_user(uc, name, PW, "viewer", must_change=False)
    uc.close()
    return app, users


def _audit(users, event):
    uc = auth.connect(users)
    rows = [r for r in auth.recent_audit(uc) if r["event"] == event]
    uc.close()
    return rows


def test_viewer_scans_quick_on_own_approved_target_only(env, tmp_path, monkeypatch):
    app, users = _viewer_app(env, tmp_path)
    monkeypatch.setattr(scanguard, "resolve", res("127.0.0.1"))
    c = app.test_client()
    sign_in(c, users, "viewer")
    page = c.get("/scans/new").get_data(as_text=True)
    assert "no approved targets" in page and "Request a target" in page
    # free-text URLs are admin-only
    assert _post(c, "/scans/start", target=LAB, profile="quick", confirm="yes").status_code == 403
    r = c.post("/targets/new", data={"csrf": _csrf(c, "/targets"), "authorised": "yes", "origin": "http://127.0.0.1:3000/", "description": "lab"})
    assert r.status_code == 302 and "is approved" in c.get("/targets").get_data(as_text=True)
    c.post("/targets/new", data={"csrf": _csrf(c, "/targets"), "authorised": "yes", "origin": "http://8.8.8.8/"})
    conn = scans.connect(tmp_path / "s.db")
    lab, public = [t["id"] for t in sorted(scans.targets(conn, owner="viewer"), key=lambda t: t["id"])]
    assert scans.target(conn, public)["status"] == "pending"
    page = c.get("/scans/new").get_data(as_text=True)
    assert f'<option value="{lab}" selected>' in page and f'<option value="{public}"' not in page
    assert 'value="full"' not in page and 'value="custom"' not in page and 'name="target"' not in page
    # active / module scans are admin-only, even on an approved lab target
    for prof in ("full", "ai", "specific:security_headers", "custom:cookies,xss"):
        assert _post(c, "/scans/start", target_id=str(lab), profile=prof, confirm="yes").status_code == 403
    # a pending (non-lab) target cannot be scanned
    assert _post(c, "/scans/start", target_id=str(public), profile="quick", confirm="yes").status_code == 403
    # someone else's target cannot be used
    other = scans.request_target(conn, "other", LAB)
    assert _post(c, "/scans/start", target_id=str(other), profile="quick", confirm="yes").status_code == 403
    assert _post(c, "/scans/start", target_id="1 OR 1", profile="quick", confirm="yes").status_code == 400
    assert not scans.history(conn)
    assert len(_audit(users, "scan_refused")) == 7          # free text, 4 admin-only profiles, pending, not theirs
    # the allowed case
    r = _post(c, "/scans/start", target_id=str(lab), profile="quick", confirm="yes")
    assert r.status_code == 302 and r.headers["Location"].endswith("/scans/1")
    for _ in range(100):
        if scans.job(conn, 1)["state"] not in scans.ACTIVE_STATES:
            break
        time.sleep(0.05)
    j = scans.job(conn, 1)
    assert (j["state"], j["username"], j["profile"], j["target_id"], j["error"]) == ("done", "viewer", "quick", lab, None)
    assert any(f"target #{lab}" in r["detail"] for r in _audit(users, "scan_start"))
    # a viewer cannot see or stop another user's scan
    c2 = app.test_client()
    sign_in(c2, users, "other")
    assert c2.get("/scans/1").status_code == 404
    assert c2.post("/scans/1/stop", data={"csrf": _csrf(c2, "/scans")}).status_code == 404
    conn.close()


def test_admin_queue_reject_and_refused_approval(env, tmp_path):
    app, users = _viewer_app(env, tmp_path)
    v = app.test_client()
    sign_in(v, users, "viewer")
    v.post("/targets/new", data={"csrf": _csrf(v, "/targets"), "authorised": "yes", "origin": "http://169.254.169.254/", "description": "metadata"})
    assert v.post("/targets/1/decide", data={"csrf": _csrf(v, "/targets"), "action": "approve"}).status_code == 403
    a = app.test_client()
    sign_in(a, users)
    page = a.get("/targets").get_data(as_text=True)
    assert "Waiting for a decision" in page and "169.254.169.254" in page
    a.post("/targets/1/decide", data={"csrf": _csrf(a, "/targets"), "action": "approve"})
    assert "cannot be approved" in a.get("/targets").get_data(as_text=True)
    conn = scans.connect(tmp_path / "s.db")
    assert scans.target(conn, 1)["status"] == "pending"
    a.post("/targets/1/decide", data={"csrf": _csrf(a, "/targets"), "action": "reject"})
    assert scans.target(conn, 1)["status"] == "rejected"
    assert a.post("/targets/1/decide", data={"csrf": _csrf(a, "/targets"), "action": "delete"}).status_code == 400
    # an admin picking a rejected target is refused with a message, not a scan
    r = _post(a, "/scans/start", target_id="1", profile="quick", confirm="yes")
    assert r.status_code == 302 and not scans.history(conn)
    events = {r["event"] for r in auth.recent_audit(auth.connect(users))}
    assert {"target_request", "target_refused", "target_rejected", "scan_refused", "forbidden"} <= events
    # a viewer only sees their own targets; the admin sees all
    assert "169.254.169.254" not in (lambda c: (sign_in(c, users, "other"), c.get("/targets").get_data(as_text=True))[1])(app.test_client())
    conn.close()


@pytest.mark.parametrize("bad", ["http://8.8.8.8/", "http://169.254.169.254/"])
def test_admin_free_text_public_and_metadata_refused_and_audited(env, tmp_path, bad):
    app, users = _viewer_app(env, tmp_path)
    c = app.test_client()
    sign_in(c, users)
    r = _post(c, "/scans/start", target=bad, profile="quick", confirm="yes")
    assert r.status_code == 302 and "not on the lab allowlist" in c.get("/scans").get_data(as_text=True)
    assert any(bad in r["detail"] for r in _audit(users, "scan_refused"))
    assert not scans.history(scans.connect(tmp_path / "s.db"))


def test_interrupted_jobs_recovered_at_start_not_on_first_scan(env, tmp_path, monkeypatch):
    """Regression (found in the live run, 2026-12-08): recovery ran when the first scan built the job
    manager, so that first scan was marked 'interrupted: the dashboard restarted'."""
    from triage.web import create_app
    app, users, reg = env
    db = tmp_path / "boot.db"
    c0 = scans.connect(db)
    stale = make(c0)                                   # left queued by a "previous" dashboard
    c0.close()
    app2 = create_app(reg, users, tmp_path / "results", secret_file=tmp_path / "key", testing=True,
                      knowledge_db=tmp_path / "knowledge.db", scans_db=db, scans_dir=tmp_path / "out2",
                      uploads_db=tmp_path / "uploads.db", uploads_dir=tmp_path / "uploads",
                      eval_db=tmp_path / "evaluation.db")
    conn = scans.connect(db)
    assert scans.job(conn, stale)["state"] == "failed"
    app2.config["SCAN_ZAP_FACTORY"] = lambda: FakeZap()
    app2.config["SCAN_BUILTIN_FACTORY"] = fake_builtin
    app2.config["SCAN_LIMITS"] = scans.Limits(poll_s=0, cooldown_s=0)
    monkeypatch.setattr(scanguard, "resolve", res("127.0.0.1"))
    c = app2.test_client()
    sign_in(c, users)
    r = _post(c, "/scans/start", target=LAB, profile="quick", confirm="yes")
    jid = int(r.headers["Location"].rsplit("/", 1)[1])
    for _ in range(100):
        if scans.job(conn, jid)["state"] not in scans.ACTIVE_STATES:
            break
        time.sleep(0.05)
    assert (scans.job(conn, jid)["state"], scans.job(conn, jid)["error"]) == ("done", None)
    conn.close()


def test_zap_client_against_a_fake_http_server():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            keys.append(self.headers.get("X-ZAP-API-Key"))
            body = {"/JSON/core/view/version/": {"version": "2.15.0"}, "/JSON/spider/action/scan/": {"scan": "7"},
                    "/JSON/spider/view/status/": {"status": "100"}}.get(self.path.split("?")[0], {})
            if self.path.startswith("/OTHER/core/other/jsonreport/"):
                body = report(LAB)
            data = json.dumps(body).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    keys = []
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    z = zapapi.ZapClient(f"http://127.0.0.1:{srv.server_port}", "KEY")
    assert z.version() == "2.15.0"
    assert z.start_spider(LAB, "c1") == "7" and z.spider_status("7") == 100
    assert z.report()["site"]
    srv.shutdown()
    assert keys and all(k == "KEY" for k in keys)                 # the key travels in ZAP's header
    assert not any("KEY" in p for p in seen)                      # and never in a URL
    assert any("subtreeOnly=true" in p and "contextName=c1" in p for p in seen)


def test_ai_proposal_approval_runs_a_specific_scan_only_when_an_admin_approves(env, tmp_path, monkeypatch):
    from triage import scanadvisor
    app, users = _viewer_app(env, tmp_path)
    app.config["SCAN_ADVISOR_FACTORY"] = lambda: FakeLLM('{"proposals": [{"category": "xss", "reason": "r1"}, '
                                                          '{"category": "sqli", "reason": "r2"}]}')
    monkeypatch.setattr(scanguard, "resolve", res("127.0.0.1"))
    conn = scans.connect(tmp_path / "s.db")

    def wait(jid):
        for _ in range(200):
            if scans.job(conn, jid)["state"] not in scans.ACTIVE_STATES:
                return scans.job(conn, jid)
            time.sleep(0.05)
        raise AssertionError("job did not finish")

    a = app.test_client()
    sign_in(a, users)
    r = _post(a, "/scans/start", target=LAB, profile="ai", confirm="yes")
    parent = wait(int(r.headers["Location"].rsplit("/", 1)[1]))
    assert parent["state"] == "done"
    xss, sqli = scanadvisor.for_job(conn, parent["id"])
    assert len(scans.history(conn)) == 1                                  # nothing ran on its own
    page = a.get(f"/scans/{parent['id']}").get_data(as_text=True)
    assert "AI suggestion, not verified" in page and "Approve and run" in page
    # a viewer cannot decide, and a proposal cannot be reached through another job's URL
    v = app.test_client()
    sign_in(v, users, "viewer")
    assert v.post(f"/scans/{parent['id']}/proposals/{xss['id']}", data={"csrf": _csrf(v, "/scans"), "action": "approve"}).status_code == 403
    assert a.post(f"/scans/999/proposals/{xss['id']}", data={"csrf": _csrf(a, "/scans"), "action": "approve"}).status_code == 404
    # approval without the authorisation tick is refused by the normal scan rules
    a.post(f"/scans/{parent['id']}/proposals/{xss['id']}", data={"csrf": _csrf(a, "/scans"), "action": "approve"})
    assert scanadvisor.get(conn, xss["id"])["status"] == "pending" and len(scans.history(conn)) == 1
    r = a.post(f"/scans/{parent['id']}/proposals/{xss['id']}", data={"csrf": _csrf(a, "/scans"), "action": "approve", "confirm": "yes"})
    child = wait(int(r.headers["Location"].rsplit("/", 1)[1]))
    assert (child["profile"], child["parent_job_id"], child["state"]) == ("specific:xss", parent["id"], "done")
    p = scanadvisor.get(conn, xss["id"])
    assert (p["status"], p["child_job_id"], p["decided_by"]) == ("approved", child["id"], "admin")
    # decided proposals stay decided; reject works
    a.post(f"/scans/{parent['id']}/proposals/{xss['id']}", data={"csrf": _csrf(a, "/scans"), "action": "approve", "confirm": "yes"})
    assert len(scans.history(conn)) == 2
    a.post(f"/scans/{parent['id']}/proposals/{sqli['id']}", data={"csrf": _csrf(a, "/scans"), "action": "reject"})
    assert scanadvisor.get(conn, sqli["id"])["status"] == "rejected" and len(scans.history(conn)) == 2
    events = {e["event"] for e in auth.recent_audit(auth.connect(users))}
    assert {"proposal_approved", "proposal_rejected", "forbidden"} <= events
    conn.close()


def test_scan_settings_page_admin_only_audited_and_applied(env, tmp_path):
    app, users = _viewer_app(env, tmp_path)
    app.config["SCAN_LIMITS"] = None                     # use saved settings, as in production
    a = app.test_client()
    sign_in(a, users)
    page = a.get("/admin/scan-settings").get_data(as_text=True)
    assert "Scans per user per day" in page and 'value="20"' in page
    a.post("/admin/scan-settings", data={"csrf": _csrf(a, "/admin/scan-settings"), "max_per_user_per_day": "1", "threads": "9"})
    page = a.get("/admin/scan-settings").get_data(as_text=True)
    assert "Saved: max_per_user_per_day=1" in page and "must be between 1 and 5" in page
    conn = scans.connect(tmp_path / "s.db")
    assert scans.load_limits(conn).max_per_user_per_day == 1 and scans.load_limits(conn).threads == 2
    assert any("max_per_user_per_day=1" in r["detail"] for r in _audit(users, "scan_settings"))
    v = app.test_client()
    sign_in(v, users, "viewer")
    assert v.get("/admin/scan-settings").status_code == 403
    # the saved quota is enforced on the next start
    scans._set(conn, scans.create_job(conn, "admin", LAB, "quick", True, scans.load_limits(conn), resolver=res("127.0.0.1")),
               state="done", finished_at="2000-01-01T00:00:00+00:00")
    _post(a, "/scans/start", target=LAB, profile="quick", confirm="yes")
    assert "daily quota reached" in a.get("/scans").get_data(as_text=True) and len(scans.history(conn)) == 1
    conn.close()


def test_target_request_needs_the_authorisation_tick(env, tmp_path):
    app, users = _viewer_app(env, tmp_path)
    c = app.test_client()
    sign_in(c, users, "viewer")
    c.post("/targets/new", data={"csrf": _csrf(c, "/targets"), "origin": LAB})
    assert "tick the box to confirm you own this target" in c.get("/targets").get_data(as_text=True)
    assert not scans.targets(scans.connect(tmp_path / "s.db"))
    assert any("authorisation not confirmed" in r["detail"] for r in _audit(users, "target_refused"))
