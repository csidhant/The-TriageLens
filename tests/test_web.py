"""Tests for the web dashboard: TOTP, sign-in with MFA, CSRF, lockout, roles, read-only data."""

import json
import re
import time

import pytest

flask = pytest.importorskip("flask")
pytest.importorskip("qrcode")
pytest.importorskip("markdown")

from triage import register  # noqa: E402
from triage.schema import Evidence, Finding, SourceTool  # noqa: E402
from triage.web import auth, create_app, render_markdown  # noqa: E402
from triage.web.__main__ import _loopback  # noqa: E402

PW = "correct-horse-battery-9"


# ---- TOTP ----------------------------------------------------------------------


def test_totp_rfc6238_vector():
    # RFC 6238 appendix B, SHA1 key "12345678901234567890", T = 59 s -> 94287082 (8 digits)
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert auth.totp_at(secret, 59, digits=8) == "94287082"
    assert auth.totp_at(secret, 1111111109, digits=8) == "07081804"


def test_totp_window_and_replay():
    s = auth.new_totp_secret()
    now = 1_800_000_000
    code = auth.totp_at(s, now)
    counter = auth.totp_match(s, code, when=now)
    assert counter == now // 30
    assert auth.totp_match(s, code, when=now + 30) == counter  # one step of drift allowed
    assert auth.totp_match(s, code, when=now + 120) is None    # too old
    assert auth.totp_match(s, code, when=now, last_counter=counter) is None  # replay refused
    assert auth.totp_match(s, "12ab56", when=now) is None


def test_password_rules():
    assert auth.password_problem("short") is not None
    assert auth.password_problem("aaaaaaaaaaaaaaaa") is not None
    assert auth.password_problem("alice-is-my-name-1", "alice") is not None
    assert auth.password_problem(PW) is None


def test_serve_refuses_non_loopback():
    assert _loopback("127.0.0.1") and _loopback("localhost") and _loopback("::1")
    assert not _loopback("0.0.0.0") and not _loopback("192.168.227.1")


def test_markdown_strips_raw_html():
    html = str(render_markdown("<script>alert(1)</script>\n\n[x](javascript:alert(1)) <b>hi</b>"))
    assert "<script>" not in html and "javascript:" not in html and "<b>" not in html


# ---- app fixtures -------------------------------------------------------------------


@pytest.fixture()
def env(tmp_path):
    reg = tmp_path / "register.db"
    conn = register.connect(reg)
    f = Finding(id="zap-1", source=SourceTool("zap"), name="Missing CSP header", url="http://127.0.0.1:3000/",
                scanner_risk="Medium", scanner_confidence="High",
                evidence=[Evidence(id="E1", kind="request_line", text="GET / HTTP/1.1")])
    conn.execute("INSERT INTO findings VALUES (?, ?, ?)", (f.id, f.source.value, f.model_dump_json()))
    conn.execute("INSERT INTO labels VALUES ('zap-1', 'genuine', 'WSTG-CONF-12', 'no CSP', '2026-11-21', 'abc')")
    for cond in ("B", "C"):
        run = f"run-{cond}"
        conn.execute("INSERT INTO runs (run_id, model, prompt_version, condition, repeat, temperature, is_pilot) "
                     "VALUES (?, 'm', '1.0', ?, 1, 0.2, 0)", (run, cond))
        parsed = {"verdict": "genuine", "explanation": "<img src=x onerror=alert(1)>", "cited_evidence": ["E1"],
                  "quotations": [], "validation_step": "check", "remediation": "add CSP", "confidence": 0.8}
        conn.execute("INSERT INTO outputs (run_id, finding_id, raw, parsed_json, valid, attempts, latency_s, verdict, checker_json) "
                     "VALUES (?, 'zap-1', '', ?, 1, 1, 12.0, 'genuine', ?)",
                     (run, json.dumps(parsed), json.dumps({"failures": 0, "failure_rate": 0.0})))
    conn.commit()
    conn.close()
    users = tmp_path / "users.db"
    uc = auth.connect(users)
    auth.create_user(uc, "admin", PW, "admin", must_change=False)
    uc.close()
    results = tmp_path / "results"
    results.mkdir()
    (results / "results_m.md").write_text("# Results\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    app = create_app(reg, users, results, secret_file=tmp_path / "key", testing=True,
                     knowledge_db=tmp_path / "knowledge.db",
                     scans_db=tmp_path / "scans.db", scans_dir=tmp_path / "scans",
                     uploads_db=tmp_path / "uploads.db", uploads_dir=tmp_path / "uploads",
                     eval_db=tmp_path / "evaluation.db")
    return app, users, reg


def _csrf(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def _secret(users, name):
    c = auth.connect(users)
    s = auth.totp_secret_of(auth.get_user(c, name))
    c.close()
    return s


def sign_in(client, users, name="admin", password=PW):
    tok = _csrf(client, "/login")
    r = client.post("/login", data={"csrf": tok, "username": name, "password": password})
    assert r.status_code == 302
    if r.headers["Location"].endswith("/mfa/setup"):
        tok = _csrf(client, "/mfa/setup")
        code = auth.totp_at(_secret(users, name), time.time())
        r = client.post("/mfa/setup", data={"csrf": tok, "code": code})
    else:
        tok = _csrf(client, "/mfa")
        # wait for a fresh time step if this code was already used
        code = auth.totp_at(_secret(users, name), time.time() + 30)
        r = client.post("/mfa", data={"csrf": tok, "code": code})
    return r


# ---- flows ------------------------------------------------------------------------------


def test_pages_need_login(env):
    app, _, _ = env
    c = app.test_client()
    for path in ("/", "/findings", "/findings/zap-1", "/runs", "/results", "/report", "/about", "/admin/users"):
        r = c.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path


def test_login_page_is_concise_and_security_focused(env):
    app, _, _ = env
    page = app.test_client().get("/login").get_data(as_text=True)
    assert "Make security findings easier to verify." in page
    assert "Evidence first" in page and "Local by design" in page and "MFA protected" in page
    assert "102 raw findings" not in page
    assert "UFCE8A-30-3" not in page
    assert "Step 1 of 2" not in page


def test_full_sign_in_with_mfa_enrolment(env):
    app, users, _ = env
    c = app.test_client()
    r = sign_in(c, users)
    assert r.status_code == 302 and r.headers["Location"].endswith("/home")   # Module 8: sign-in lands on Home
    page = c.get("/").get_data(as_text=True)
    assert "Overview" in page and "Missing CSP" not in page  # overview shows counts, not findings
    detail = c.get("/findings/zap-1").get_data(as_text=True)
    assert "Missing CSP header" in detail
    assert "<img src=x" not in detail and "&lt;img src=x" in detail  # model output escaped
    assert "<td>1</td>" in c.get("/results").get_data(as_text=True)
    c2 = auth.connect(users)
    assert auth.get_user(c2, "admin")["totp_confirmed"] == 1


def test_password_alone_is_not_enough(env):
    app, _, _ = env
    c = app.test_client()
    tok = _csrf(c, "/login")
    c.post("/login", data={"csrf": tok, "username": "admin", "password": PW})
    assert c.get("/").status_code == 302  # still not signed in before the MFA step


def test_wrong_mfa_code_refused(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users)
    c.post("/logout", data={"csrf": _csrf(c, "/")})
    tok = _csrf(c, "/login")
    c.post("/login", data={"csrf": tok, "username": "admin", "password": PW})
    tok = _csrf(c, "/mfa")
    r = c.post("/mfa", data={"csrf": tok, "code": "000000"})
    assert r.status_code == 200 and "not valid" in r.get_data(as_text=True)
    assert c.get("/").status_code == 302


def test_csrf_required(env):
    app, _, _ = env
    c = app.test_client()
    c.get("/login")
    r = c.post("/login", data={"username": "admin", "password": PW})
    assert r.status_code == 400


def test_lockout_after_five_failures(env):
    app, users, _ = env
    c = app.test_client()
    for _ in range(5):
        tok = _csrf(c, "/login")
        c.post("/login", data={"csrf": tok, "username": "admin", "password": "wrong-password-123"})
    tok = _csrf(c, "/login")
    r = c.post("/login", data={"csrf": tok, "username": "admin", "password": PW})
    assert r.status_code == 401  # right password, but locked
    events = [e["detail"] for e in auth.recent_audit(auth.connect(users))]
    assert any("locked" in (d or "") for d in events)


def test_admin_creates_user_who_must_change_password(env):
    app, users, _ = env
    admin = app.test_client()
    sign_in(admin, users)
    tok = _csrf(admin, "/admin/users")
    html = admin.post("/admin/users", data={"csrf": tok, "username": "viewer1", "role": "viewer"}).get_data(as_text=True)
    temp = re.search(r'<div class="secretbox">([^<]+)</div>', html).group(1)

    v = app.test_client()
    r = sign_in(v, users, "viewer1", temp)
    assert r.headers["Location"].endswith("/password")
    tok = _csrf(v, "/password")
    r = v.post("/password", data={"csrf": tok, "current": temp, "new": "viewer-new-pass-42", "again": "viewer-new-pass-42"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/home")
    assert v.get("/findings").status_code == 200
    assert v.get("/admin/users").status_code == 403  # viewers cannot administer


def test_disable_ends_session(env):
    app, users, _ = env
    admin = app.test_client()
    sign_in(admin, users)
    tok = _csrf(admin, "/admin/users")
    html = admin.post("/admin/users", data={"csrf": tok, "username": "v2", "role": "viewer"}).get_data(as_text=True)
    temp = re.search(r'<div class="secretbox">([^<]+)</div>', html).group(1)
    v = app.test_client()
    sign_in(v, users, "v2", temp)
    tok = _csrf(v, "/password")
    v.post("/password", data={"csrf": tok, "current": temp, "new": "another-good-pass-7", "again": "another-good-pass-7"})
    assert v.get("/").status_code == 200
    uid = auth.get_user(auth.connect(users), "v2")["id"]
    tok = _csrf(admin, "/admin/users")
    admin.post(f"/admin/users/{uid}", data={"csrf": tok, "action": "disable"})
    assert v.get("/").status_code == 302  # session ended at once


def test_register_is_read_only(env):
    from triage.web import data
    _, _, reg = env
    conn = data.connect_ro(reg)
    with pytest.raises(Exception):
        conn.execute("DELETE FROM labels")


def test_security_headers(env):
    app, _, _ = env
    r = app.test_client().get("/login")
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_command_line_user_admin(tmp_path, monkeypatch, capsys):
    from triage.web import __main__ as cli
    users = str(tmp_path / "u.db")
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW)
    assert cli.main(["--users-db", users, "serve"]) == 1          # refuses to start without an admin
    assert cli.main(["--users-db", users, "add-user", "boss", "--admin"]) == 0
    assert cli.main(["--users-db", users, "add-user", "boss"]) == 1  # duplicate
    assert cli.main(["--users-db", users, "serve", "--host", "0.0.0.0"]) == 1
    assert cli.main(["--users-db", users, "list-users"]) == 0
    assert "boss" in capsys.readouterr().out
    assert cli.main(["--users-db", users, "reset-mfa", "boss"]) == 0
    assert cli.main(["--users-db", users, "unlock", "boss"]) == 0
    assert cli.main(["--users-db", users, "unlock", "nobody"]) == 1


def test_compare_and_accuracy_pages_need_login_and_render(env):
    app, users, _ = env
    c = app.test_client()
    for path in ("/compare", "/accuracy"):
        assert c.get(path).status_code == 302
    sign_in(c, users)
    page = c.get("/compare").get_data(as_text=True)
    assert "Scanner comparison" in page and "Possible false positives" in page
    assert c.get("/compare?mode=scanner_vs_C").status_code == 200
    assert c.get("/compare?mode=<script>").status_code == 200       # unknown mode falls back, never echoed
    acc = c.get("/accuracy").get_data(as_text=True)
    assert "<h1>Triage accuracy</h1>" in acc and "Framework without AI" in acc and "TP" in acc
    assert c.get("/accuracy?det=nonsense").status_code == 200


def test_knowledge_page(env, tmp_path):
    from triage import embed, kb
    app, users, _ = env
    c = app.test_client()
    assert c.get("/knowledge").status_code == 302
    sign_in(c, users)
    assert "No knowledge base yet" in c.get("/knowledge").get_data(as_text=True)
    path = tmp_path / "k.db"
    conn = kb.connect(path)
    kb.import_records(conn, [{"id": "CWE-89", "title": "SQL injection", "category": "SQL injection", "source": "MITRE CWE",
                              "source_url": "https://cwe.mitre.org/data/definitions/89.html", "license": "CWE terms of use",
                              "summary": "Untrusted input is used to build a database query.", "cwe": [89]}])
    kb.build_index(conn, embed.HashingEmbedder())
    conn.close()
    app.config["KNOWLEDGE_DB"] = str(path)
    page = c.get("/knowledge?q=database+query+injection&cat=<script>").get_data(as_text=True)
    assert "CWE-89" in page and "<script>" not in page
    assert "Snapshot hash" in page and "general 1" in page


def test_admin_runs_condition_d_for_one_finding_from_dashboard(env, tmp_path):
    import json
    import sqlite3
    from pathlib import Path

    from triage import embed, kb
    from triage.llm import LLMResult

    app, users, reg = env
    kb_path = tmp_path / "knowledge.db"
    conn = kb.connect(kb_path)
    seed = Path(__file__).resolve().parents[1] / "data" / "kb" / "seed_standards_and_labs.json"
    kb.import_file(conn, seed)
    kb.build_index(conn, embed.HashingEmbedder())
    conn.close()
    app.config["KNOWLEDGE_DB"] = str(kb_path)

    class FakeClient:
        def chat(self, model, system, user, **kwargs):
            # A prompt v2.0 answer that quotes (up to) the first 20 characters of E1 exactly, so the checker passes.
            e1 = user.split("[E1] ", 1)[1].split(":\n", 1)[1].split("\n\n", 1)[0][:20]
            return LLMResult(
                model=model,
                content=json.dumps({
                    "verdict": "genuine",
                    "condition_present": {"answer": "yes", "evidence_ids": ["E1"],
                                          "quotes": [{"evidence_id": "E1", "text": e1}]},
                    "resource_sensitivity": "public",
                    "exploitability_evidence": [],
                    "missing_evidence": [],
                    "explanation": "The stored response evidence supports this finding.",
                    "validation_step": "Check the response headers manually.",
                    "remediation": "Configure an appropriate Content-Security-Policy.",
                }),
                latency_s=0.1,
                prompt_tokens=1,
                output_tokens=1,
            )

    app.config["RAG_CLIENT_FACTORY"] = FakeClient
    admin = app.test_client()
    sign_in(admin, users)
    url = "/findings/zap-1/rag"
    response = admin.post(url, data={"csrf": _csrf(admin, "/findings/zap-1")})
    assert response.status_code == 302
    page = admin.get("/findings/zap-1").get_data(as_text=True)
    assert "Latest Condition D result" in page
    assert "The stored response evidence supports this finding." in page
    assert 'class="tag t-admin">Likely</span>' in page
    assert "Knowledge withheld (contamination guard): dvwa, juice-shop" in page

    with sqlite3.connect(kb_path) as db:
        assert db.execute("SELECT COUNT(*) FROM rag_analyses WHERE finding_id = 'zap-1'").fetchone()[0] == 1
    with sqlite3.connect(reg) as db:
        assert db.execute("SELECT COUNT(*) FROM labels").fetchone()[0] == 1

    viewer_pw = "bright-strong-password-24"
    users_conn = auth.connect(users)
    auth.create_user(users_conn, "viewer", viewer_pw, "viewer", must_change=False)
    users_conn.close()
    viewer = app.test_client()
    sign_in(viewer, users, "viewer", viewer_pw)
    denied = viewer.post(url, data={"csrf": _csrf(viewer, "/findings/zap-1")})
    assert denied.status_code == 403


def test_finding_page_reads_a_knowledge_db_from_before_the_tag_migration(env, tmp_path):
    import sqlite3

    from triage import kb

    app, users, _ = env
    path = tmp_path / "old_knowledge.db"
    old = sqlite3.connect(path)
    old.executescript(kb.SCHEMA)  # version-1 layout: no excluded_tags column
    old.execute("PRAGMA user_version = 1")
    old.execute("INSERT INTO rag_analyses (run_id, finding_id, model, valid, classification, output_json, flags, retrieved,"
                " latency_s, created_at) VALUES ('r', 'zap-1', 'm', 1, 'Potential', 'null', '[]', '[]', 1.0, '2026-12-08')")
    old.commit()
    old.close()
    app.config["KNOWLEDGE_DB"] = str(path)
    c = app.test_client()
    sign_in(c, users)
    page = c.get("/findings/zap-1").get_data(as_text=True)
    assert "Latest Condition D result" in page and "not recorded" in page
    with sqlite3.connect(path) as db:  # the dashboard only reads it, so it stays at version 1
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
