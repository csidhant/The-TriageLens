"""Module 8: the Home page, grouped sidebar and status chips.

Home shows the signed-in user's own work (admins: everyone's), counts computed from stored data, and a queue of
findings that need a person, ordered by severity and then by how uncertain the AI class is. Nothing on it
decides a class. The chips probe only when configured and are cached.
"""

import json

import pytest

from triage import home, scanfindings, scans
from triage import findingtriage as ft
from triage.web import auth, status
from test_scans import LAB
from test_web import PW, env, sign_in  # noqa: F401

PIN = lambda h, p: frozenset({"127.0.0.1"})  # noqa: E731


def _analysis(conn, r, level, passed=True):
    conn.execute("INSERT INTO finding_analyses (finding_id, job_id, model, prompt_version, valid, checker_json, ai_level,"
                 " requested_by, created_at) VALUES (?, ?, 'm', 'rag-2.0', 1, ?, ?, 'x', 'now')",
                 (r["id"], r["job_id"], json.dumps({"passed": passed}), level))
    conn.commit()


def _scan(conn, user, findings):
    jid = scans.create_job(conn, user, LAB, "quick", True, limits=scans.Limits(cooldown_s=0), resolver=PIN)
    scans._set(conn, jid, state="done", report_path="x.json", finished_at=scans._now(), started_at=scans._now())
    scanfindings.save(conn, jid, [scanfindings.ScanFinding("zap", rid, name, cat, LAB + path, sev, "High",
                                                           evidence_response="HTTP/1.1 200 OK")
                                  for rid, name, cat, path, sev in findings])
    return jid, scanfindings.for_job(conn, jid)


@pytest.fixture
def world(env, tmp_path):
    app, users, _ = env
    app.config.update(SCANS_DB=str(tmp_path / "s.db"), UPLOADS_DB=str(tmp_path / "u.db"), UPLOADS_DIR=str(tmp_path / "f"))
    uc = auth.connect(users)
    for n in ("alice", "bob"):
        auth.create_user(uc, n, PW, "user", must_change=False)
    uc.close()
    c = scans.connect(app.config["SCANS_DB"])
    a_job, a_rows = _scan(c, "alice", [
        ("10038", "CSP Header Not Set", "security_headers", "a", "Medium"),
        ("40018", "SQL Injection", "sqli", "b", "High"),
        ("10021", "X-Content-Type-Options Missing", "security_headers", "c", "Low"),
        ("10020", "Anti-clickjacking Header", "security_headers", "d", "Medium"),
        ("10036", "Server Leaks Version", "version_disclosure", "e", "Low"),
        ("10112", "Session Management Response", "session_management", "f", "Info"),
    ])
    by = {r["name"]: r for r in a_rows}          # for_job sorts by severity and name, so look rows up by name
    _analysis(c, by["CSP Header Not Set"], "Potential")
    _analysis(c, by["SQL Injection"], "Likely")
    _analysis(c, by["X-Content-Type-Options Missing"], "Needs Manual Verification", passed=False)
    _analysis(c, by["Anti-clickjacking Header"], "Needs Manual Verification")
    _analysis(c, by["Server Leaks Version"], "Likely")
    ft.add_manual(c, by["Server Leaks Version"], "genuine", "Checked the Server header in the response myself.", "alice")
    b_job, b_rows = _scan(c, "bob", [("40018", "Bob SQL Injection", "sqli", "z", "High")])
    _analysis(c, b_rows[0], "Potential")
    c.close()
    return app, users, a_job, a_rows, b_job


def test_summary_counts_and_queue_order(world):
    app, _, a_job, a_rows, _ = world
    c = scans.connect(app.config["SCANS_DB"])
    s = home.summary(c, [], "alice", "alice")
    assert s["scans"]["total"] == 1 and s["findings"] == 6
    assert s["levels"]["Confirmed"] == 1 and s["confirmed_by_you"] == 1
    # the unanalysed session-management finding is an assisted-manual category: Needs Manual Verification by rule
    assert s["open"] == 5 and s["not_analysed"] == 0
    # severity first, then the least certain class: High Likely, Medium NMV, Medium Potential, Low NMV, Info NMV
    assert [d["name"] for d in s["queue"]] == ["SQL Injection", "Anti-clickjacking Header", "CSP Header Not Set",
                                               "X-Content-Type-Options Missing", "Session Management Response"]
    assert s["queue"][-1]["decision"].decided_by == "category rule"
    assert all(d["decision"].final != "Confirmed" for d in s["queue"])
    assert "Bob SQL Injection" not in [d["name"] for d in s["queue"]]                    # bob's work is not alice's
    everyone = home.summary(c, [], None, "admin")
    assert everyone["findings"] == 7 and everyone["confirmed_by_you"] == 0              # alice confirmed it, not admin
    assert everyone["queue"][0]["name"] in ("SQL Injection", "Bob SQL Injection")


def test_home_page_shows_own_work_and_links_to_verify(world):
    app, users, a_job, a_rows, b_job = world
    alice = app.test_client()
    r = sign_in(alice, users, "alice")
    assert r.headers["Location"].endswith("/home")                                     # sign-in lands on Home
    page = alice.get("/home").get_data(as_text=True)
    assert "Your scans and uploads" in page and "Needs a human decision" in page
    sqli = next(r for r in a_rows if r["name"] == "SQL Injection")
    assert f"/scans/{a_job}/findings/{sqli['id']}" in page and "Bob SQL Injection" not in page
    assert "style=" not in page                                                         # CSP: no inline styles
    assert "Research · frozen" in page and "Workspace" in page and ">Users<" not in page  # no Admin group for users
    admin = app.test_client()
    sign_in(admin, users, "admin")
    page = admin.get("/home").get_data(as_text=True)
    assert "Scans and uploads of all users" in page and "Bob SQL Injection" in page and ">Users<" in page


def test_status_chips_render_without_probing_in_tests_and_use_a_probe_when_given(world):
    app, users, *_ = world
    c = app.test_client()
    sign_in(c, users, "alice")
    page = c.get("/home").get_data(as_text=True)
    assert "AI model: not checked" in page and "Scanner: not checked" in page and "Study: v1 frozen" in page
    assert "alice · user · MFA on" in page
    status.clear()
    app.config["STATUS_PROBE"] = lambda: {"model": "up", "zap": "down"}
    page = c.get("/scans").get_data(as_text=True)                                       # every page, not only Home
    assert "AI model: ready" in page and "Scanner: offline" in page and "make zap-up" in page and "chip-down" in page
    status.clear()


def test_status_probe_is_cached():
    status.clear()
    calls = []
    t = [0.0]

    def probe():
        calls.append(1)
        return {"model": "up", "zap": "up"}
    for when in (0, 10, 29):
        t[0] = when
        status.current("http://127.0.0.1:8090", probe, now=lambda: t[0])
    assert len(calls) == 1
    t[0] = 31
    status.current("http://127.0.0.1:8090", probe, now=lambda: t[0])
    assert len(calls) == 2
    status.clear()


def test_probe_reports_down_when_nothing_answers(monkeypatch):
    monkeypatch.setenv("TRIAGE_LLM_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("TRIAGE_LLM_API", "openai")
    import importlib
    from triage import llm
    importlib.reload(llm)
    try:
        assert status.probe("http://127.0.0.1:9") == {"model": "down", "zap": "down"}
    finally:
        monkeypatch.undo()
        importlib.reload(llm)


def test_older_severity_names_are_normalised(world):
    app, *_ = world
    c = scans.connect(app.config["SCANS_DB"])
    c.execute("UPDATE scan_findings SET severity = 'Informational' WHERE severity = 'Info'")
    c.commit()
    s = home.summary(c, [], "alice", "alice")
    assert s["severity_all"]["Info"] == 1 and sum(s["severity_all"].values()) == s["findings"]
