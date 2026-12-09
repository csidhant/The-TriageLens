"""Module 10: engineering rules.

* migrations are plain numbered SQL files with a schema_version table (changed or gapped files are refused);
* every input passes one validation layer (web/forms.py); no route reads request.form/args/files itself;
* secrets live in an env file outside the project, MFA secrets are encrypted in the database, and no secret
  reaches the audit table or the structured log;
* scans started, stopped, approved, imported and exported are audited and also written as structured log lines.
"""

import json
import os
import re
import shutil
import sqlite3
from pathlib import Path

import pytest

from triage import logs, migrate, scans, secretstore, uploads
from triage.evalv2 import store
from triage.web import auth, forms
from test_web import PW, _csrf, env, sign_in  # noqa: F401

SRC = Path(__file__).resolve().parents[1] / "src" / "triage"
DATABASES = ("scans", "uploads", "knowledge", "evaluation", "web_users")


# ---- migrations ---------------------------------------------------------------------------------

def test_every_database_has_contiguous_numbered_sql_files():
    for db in DATABASES:
        steps = migrate.load(db)
        assert [s.number for s in steps] == list(range(1, len(steps) + 1))
        for s in steps:
            assert re.fullmatch(r"[0-9a-f]{64}", s.sha256) and all(";" not in st[-1:] for st in s.statements)
    assert len(migrate.load("scans")) == len(scans.MIGRATIONS) == 6


def test_split_keeps_trigger_bodies_and_drops_comments():
    sql = ("-- a comment; with a semicolon\nCREATE TABLE t (a TEXT DEFAULT 'x;y');\n"
           "CREATE TRIGGER t_ro BEFORE UPDATE ON t BEGIN SELECT RAISE(ABORT, 'frozen'); END;\n-- end\n")
    st = migrate.split_sql(sql)
    assert len(st) == 2 and st[1].startswith("CREATE TRIGGER") and st[1].endswith("END")
    with pytest.raises(ValueError):
        migrate.split_sql("CREATE TABLE x (a")


def _copy_root(tmp_path, db):
    root = tmp_path / "migrations"
    shutil.copytree(migrate.ROOT / db, root / db)
    return root


def test_existing_database_is_backfilled_then_new_steps_recorded(tmp_path):
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.executescript(uploads.SCHEMA)
    c.execute("PRAGMA user_version = 2")              # an uploads.db migrated before Module 10
    c.commit()
    assert migrate.migrate(c, migrate.load("uploads")) == 3
    rows = migrate.applied(c)
    assert [r[0] for r in rows] == [1, 2, 3] and "before schema_version existed" in rows[0][4] and rows[2][4] == ""
    assert "engine" in [r[1] for r in c.execute("PRAGMA table_info(uploads)")]
    # a new numbered file is applied once and recorded with its hash
    root = _copy_root(tmp_path, "uploads")
    (root / "uploads" / "0004_note_column.sql").write_text("-- test step\nALTER TABLE uploads ADD COLUMN note TEXT;\n")
    steps = migrate.load("uploads", root)
    assert migrate.migrate(c, steps) == 4 and migrate.version(c) == 4
    assert migrate.applied(c)[-1][1] == "note_column" and migrate.applied(c)[-1][2] == steps[-1].sha256
    assert migrate.migrate(c, steps) == 4                                         # idempotent


def test_an_applied_file_that_changed_is_refused(tmp_path):
    c = sqlite3.connect(tmp_path / "u.db")
    c.executescript(uploads.SCHEMA)
    migrate.migrate(c, migrate.load("uploads"))
    root = _copy_root(tmp_path, "uploads")
    f = root / "uploads" / "0003_import_engine.sql"
    f.write_text(f.read_text() + "\n-- edited later\n")
    with pytest.raises(RuntimeError, match="changed after it was applied"):
        migrate.migrate(c, migrate.load("uploads", root))


def test_gaps_and_bad_names_are_refused(tmp_path):
    root = _copy_root(tmp_path, "uploads")
    (root / "uploads" / "0002_uploads_user_index.sql").rename(root / "uploads" / "0005_late.sql")
    with pytest.raises(ValueError, match="no gaps"):
        migrate.load("uploads", root)


def test_evaluation_db_freeze_triggers_survive_migration(tmp_path):
    c = store.connect(tmp_path / "e.db")
    assert [r[0] for r in migrate.applied(c)] == [1, 2]
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert names                                      # the frozen-table triggers are still there


# ---- one validation layer -----------------------------------------------------------------------

def test_no_route_reads_request_input_outside_the_forms_layer():
    pattern = re.compile(r"request\.(form|args|files|values|get_json|json|data|stream|cookies)\b")
    offenders = []
    for p in (SRC / "web").glob("*.py"):
        if p.name == "forms.py":
            continue
        for n, line in enumerate(p.read_text().splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{p.name}:{n}: {line.strip()}")
    assert offenders == []


def test_models_cut_fall_back_and_refuse():
    f = forms.ScanStart.model_validate({"target_id": " 12 ", "profile": "x" * 200, "categories": ["a" * 99] * 30})
    assert f.target_id == "12" and len(f.profile) == 60 and len(f.chosen_categories()) == 20
    assert all(len(c) == 41 for c in f.categories)
    for bad in ("12a", "1234567890", "-1"):
        with pytest.raises(Exception):
            forms.ScanStart.model_validate({"target_id": bad})
    assert forms.TriageQuery.model_validate({"src": "Z", "fmt": "exe"}).src == "C"
    assert forms.ReportQuery.model_validate({"fmt": "../../etc"}).fmt == "md"
    assert forms.EvaluationQuery.model_validate({"group": "1; DROP"}).group is None
    with pytest.raises(Exception):
        forms.PasswordChange.model_validate({"new": "x" * 2000})
    h = forms.HistoryQuery.model_validate({"from": "2026-12-01", "to": "2026-12-09"})
    assert h.raw()["from"] == "2026-12-01"


def test_bad_input_gets_400_through_the_app(env):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")
    tok = _csrf(c, "/scans")
    assert c.post("/scans/start", data={"csrf": tok, "target_id": "99999999999", "profile": "quick"}).status_code == 400
    assert c.post("/scans/start", data={"csrf": tok, "target_id": "1 OR 1=1", "profile": "quick"}).status_code == 400
    tok = _csrf(c, "/password")
    assert c.post("/password", data={"csrf": tok, "current": PW, "new": "y" * 5000, "again": "y" * 5000}).status_code == 400


# ---- secrets ------------------------------------------------------------------------------------

def test_secrets_file_outside_project_and_private(tmp_path, monkeypatch):
    p = tmp_path / "cfg" / "secrets.env"
    kali = tmp_path / "kali.env"
    kali.write_text("export TRIAGE_ZAP_KEY=zap-key-from-kali-env-123\nexport OTHER=1\n")
    old = tmp_path / "web_secret.key"
    old.write_bytes(b"\x01" * 32)
    monkeypatch.delenv("TRIAGE_TOTP_KEY")
    origin = secretstore.init(p, kali_env=kali, old_flask_key=old)
    assert origin["TRIAGE_ZAP_KEY"] == "kali.env" and origin["TRIAGE_TOTP_KEY"] == "generated"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    vals = secretstore.read(p)
    assert vals["TRIAGE_ZAP_KEY"] == "zap-key-from-kali-env-123" and vals["TRIAGE_FLASK_SECRET"] == "01" * 32
    again = secretstore.init(p, kali_env=kali, old_flask_key=old)               # existing values are kept
    assert set(again.values()) == {"secrets file"} and secretstore.read(p) == vals
    os.chmod(p, 0o644)
    with pytest.raises(secretstore.SecretsError, match="chmod 600"):
        secretstore.read(p)
    inside = secretstore.PROJECT_ROOT / "tests" / "_tmp_secrets.env"
    try:
        inside.write_text("export TRIAGE_ZAP_KEY=x\n")
        os.chmod(inside, 0o600)
        with pytest.raises(secretstore.SecretsError, match="inside the project"):
            secretstore.read(inside)
    finally:
        inside.unlink(missing_ok=True)
    monkeypatch.setenv("TRIAGE_SECRETS_FILE", str(p))
    os.chmod(p, 0o600)
    secretstore.clear_cache()
    monkeypatch.setenv("TRIAGE_ZAP_KEY", "from-environment")
    assert secretstore.get("TRIAGE_ZAP_KEY") == "from-environment"                # the environment wins
    monkeypatch.delenv("TRIAGE_ZAP_KEY")
    assert secretstore.get("TRIAGE_ZAP_KEY") == "zap-key-from-kali-env-123"


def test_dashboard_refuses_to_start_without_a_session_key(tmp_path, monkeypatch):
    from triage.web import create_app
    monkeypatch.delenv("TRIAGE_FLASK_SECRET", raising=False)
    with pytest.raises(secretstore.SecretsError, match="secrets-init"):
        create_app(tmp_path / "r.db", tmp_path / "u.db", tmp_path, testing=True)


def test_mfa_secrets_are_encrypted_at_rest(env, monkeypatch):
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users, "admin")                                  # enrols MFA through the real pages
    conn = auth.connect(users)
    stored = auth.get_user(conn, "admin")["totp_secret"]
    plain = auth.totp_secret_of(auth.get_user(conn, "admin"))
    assert stored.startswith("fernet:") and plain not in stored and re.fullmatch(r"[A-Z2-7]{32}", plain)
    # a secret written before Module 10 is encrypted the next time the database is opened
    conn.execute("UPDATE users SET totp_secret = ? WHERE username = 'admin'", (plain,))
    conn.commit()
    conn = auth.connect(users)
    assert auth.get_user(conn, "admin")["totp_secret"].startswith("fernet:")
    assert auth.totp_secret_of(auth.get_user(conn, "admin")) == plain
    # with the wrong key the secret cannot be read, and the error says why
    from cryptography.fernet import Fernet
    monkeypatch.setenv("TRIAGE_TOTP_KEY", Fernet.generate_key().decode())
    with pytest.raises(secretstore.SecretsError, match="wrong key"):
        auth.totp_secret_of(auth.get_user(conn, "admin"))


# ---- structured log and audit -------------------------------------------------------------------

def _log_lines(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines()] if Path(path).exists() else []


def test_log_drops_secret_fields_and_redacts_secret_values(tmp_path, monkeypatch):
    log = tmp_path / "t.jsonl"
    monkeypatch.setenv("TRIAGE_LOG_FILE", str(log))
    monkeypatch.setenv("TRIAGE_ZAP_KEY", "super-secret-zap-key-value")
    logs.event("test.event", user="alice", password="hunter2hunter2", csrf="abc", api_key="k",
               detail="called ZAP with apikey=super-secret-zap-key-value")
    logs.close_all()
    (rec,) = _log_lines(log)
    assert rec["event"] == "test.event" and rec["user"] == "alice" and rec["level"] == "info"
    assert "password" not in rec and "csrf" not in rec and "api_key" not in rec
    assert "super-secret" not in json.dumps(rec) and "[secret]" in rec["detail"]


def test_audited_actions_reach_the_log_and_no_secret_leaks(env, tmp_path, monkeypatch):
    app, users, _ = env
    log = tmp_path / "flow.jsonl"
    monkeypatch.setenv("TRIAGE_LOG_FILE", str(log))
    monkeypatch.setenv("TRIAGE_ZAP_KEY", "zap-key-that-must-not-leak")
    app.config.update(SCANS_DB=str(tmp_path / "s.db"), UPLOADS_DB=str(tmp_path / "u.db"), UPLOADS_DIR=str(tmp_path / "f"))
    c = app.test_client()
    sign_in(c, users, "admin")
    sc = scans.connect(app.config["SCANS_DB"])
    jid = scans.create_job(sc, "admin", "http://127.0.0.1:3000/", "quick", True, resolver=lambda h, p: frozenset({"127.0.0.1"}))
    scans._set(sc, jid, state="done", report_path="x", finished_at=scans._now())
    assert c.get(f"/compare/download?mode=pick&a=scan:{jid}&b=scan:{jid}").status_code == 200    # export
    assert c.get(f"/scans/{jid}/report?fmt=json").status_code == 200                              # export
    tok = _csrf(c, "/targets")
    c.post("/targets/new", data={"csrf": tok, "origin": "http://127.0.0.1:3000", "authorised": "yes"})  # approved (lab)
    logs.close_all()
    events = [r["event"] for r in _log_lines(log)]
    assert "audit.login_ok" in events or any(e.startswith("audit.login") for e in events)
    assert events.count("audit.download") == 2 and "audit.target_request" in events
    conn = auth.connect(users)
    details = [r["detail"] for r in conn.execute("SELECT detail FROM audit")]
    assert any(d.startswith("comparison pick scan:") for d in details)
    plain = auth.totp_secret_of(auth.get_user(conn, "admin"))
    everything = log.read_text() + "\n".join(details)
    for secret in (PW, plain, "zap-key-that-must-not-leak"):
        assert secret not in everything
    for r in conn.execute("SELECT * FROM users"):
        assert plain not in " ".join(str(v) for v in tuple(r))                                    # not in clear in the DB


def test_scan_runner_writes_a_structured_line_when_a_job_ends(tmp_path, monkeypatch):
    log = tmp_path / "run.jsonl"
    monkeypatch.setenv("TRIAGE_LOG_FILE", str(log))
    db = tmp_path / "s.db"
    c = scans.connect(db)
    jid = scans.create_job(c, "alice", "http://127.0.0.1:3000/", "quick", True, resolver=lambda h, p: frozenset({"127.0.0.1"}))

    def no_zap():
        raise ConnectionError("refused")
    scans.Manager(db, no_zap).start(jid).join(5)
    logs.close_all()
    (rec,) = [r for r in _log_lines(log) if r["event"] == "scan.finished"]
    assert rec["job"] == jid and rec["state"] == "failed" and rec["level"] == "warning" and "cannot reach ZAP" in rec["error"]


# ---- security review fixes ----------------------------------------------------------------------

def test_entity_declaration_after_a_long_comment_is_still_refused():
    """Security review: the quick text check read only the first 200 KB; the parser check covers the whole file."""
    from triage.parsers import upload as parse
    padded = b"<?xml version='1.0'?><!--" + b"x" * 300_000 + b"--><!DOCTYPE i [<!ENTITY a 'b'>]><issues>&a;</issues>"
    with pytest.raises(parse.UploadError, match="ENTITY"):
        parse._xml_root(padded)
    external = b"<?xml version='1.0'?><!--" + b"x" * 300_000 + b"--><!DOCTYPE i SYSTEM 'file:///etc/passwd'><issues/>"
    with pytest.raises(parse.UploadError, match="external DTD"):
        parse._xml_root(external)
    burp_style = b"<?xml version='1.0'?><!DOCTYPE issues [<!ELEMENT issues (issue*)>]><issues></issues>"
    assert parse._xml_root(burp_style).tag == "issues"          # Burp's harmless internal DTD is still accepted


def test_idle_and_absolute_session_limits_end_the_session(env):
    """Security review: the 30-minute idle and 8-hour absolute limits had no automated test."""
    import time as _t
    from triage import web
    app, users, _ = env
    for key, age in (("seen", web.IDLE_SECONDS + 5), ("born", web.ABSOLUTE_SECONDS + 5)):
        c = app.test_client()
        sign_in(c, users, "admin")
        assert c.get("/home").status_code == 200
        with c.session_transaction() as s:
            s[key] = _t.time() - age
        r = c.get("/home")
        assert r.status_code == 302 and r.headers["Location"].endswith("/login"), key
        assert "timed out" in c.get("/login").get_data(as_text=True)
