"""Module 7 acceptance: roles and ownership.

Done when (plan p. 11): user A gets 404 on user B's scan, report and comparison by direct URL, and a user
gets 403 on every admin route. The routes are read from the app itself, so a route added later is covered:
every admin route is tried, and every route that takes a record id must call require_owner_or_admin (or be
admin-only), which a source check enforces.
"""

import inspect
import re
import sqlite3

import pytest

from triage import scanfindings, scans
from triage.web import auth
from test_scans import LAB
from test_uploads import ZAP_XML, post_file
from test_web import PW, _csrf, env, sign_in  # noqa: F401

PIN = lambda h, p: frozenset({"127.0.0.1"})  # noqa: E731


@pytest.fixture
def two_users(env, tmp_path):
    app, users, reg = env
    app.config.update(UPLOADS_DB=str(tmp_path / "u.db"), UPLOADS_DIR=str(tmp_path / "files"),
                      SCANS_DB=str(tmp_path / "s.db"))
    uc = auth.connect(users)
    for n in ("alice", "bob"):
        auth.create_user(uc, n, PW, "user", must_change=False)
    uc.close()
    clients = {}
    for n in ("alice", "bob", "admin"):
        clients[n] = app.test_client()
        sign_in(clients[n], users, n)
    return app, users, clients


def _bob_scan(app):
    sc = scans.connect(app.config["SCANS_DB"])
    jid = scans.create_job(sc, "bob", LAB, "quick", True, resolver=PIN)
    scans._set(sc, jid, state="done", report_path="x.json", finished_at=scans._now(), started_at=scans._now())
    scanfindings.save(sc, jid, [scanfindings.ScanFinding("zap", "10038", "CSP Header Not Set", "security_headers", LAB,
                                                         "Medium", "High", evidence_response="HTTP/1.1 200 OK")])
    fid = scanfindings.for_job(sc, jid)[0]["id"]
    sc.close()
    return jid, fid


def test_user_a_gets_404_on_user_b_scan_report_upload_and_comparison(two_users):
    app, _, c = two_users
    alice, bob, admin = c["alice"], c["bob"], c["admin"]
    jid, fid = _bob_scan(app)
    assert post_file(bob, ZAP_XML, "bob.xml").status_code == 302                       # bob's upload is #1
    gets = [f"/scans/{jid}", f"/scans/{jid}/findings/{fid}", f"/scans/{jid}/report?fmt=md", f"/scans/{jid}/report?fmt=html",
            f"/scans/{jid}/report?fmt=json", "/uploads/1", "/uploads/1/findings.csv",
            f"/compare?mode=pick&a=scan:{jid}&b=upload:1", f"/compare/download?mode=pick&a=scan:{jid}&b=upload:1"]
    for url in gets:
        assert bob.get(url).status_code == 200, url                                 # the owner sees it
        assert admin.get(url).status_code == 200, url                               # so does an admin
        assert alice.get(url).status_code == 404, url                               # another user: as if missing
    tok = _csrf(alice, "/scans")
    posts = [(f"/scans/{jid}/stop", {}), (f"/scans/{jid}/analyse", {}),
             (f"/scans/{jid}/findings/{fid}/verify", {"action": "verifier"}), ("/uploads/1/delete", {})]
    for url, data in posts:
        assert alice.post(url, data={"csrf": tok, **data}).status_code == 404, url
    # a missing record looks the same as someone else's, so ids cannot be probed
    for url in (f"/scans/{jid + 99}", f"/scans/{jid + 99}/report?fmt=md", "/uploads/99", "/compare?mode=pick&a=scan:999&b=upload:1"):
        assert alice.get(url).status_code == 404, url
    assert bob.get("/uploads/1").status_code == 200                                 # nothing was deleted


def test_a_user_gets_403_on_every_admin_route(two_users):
    app, users, c = two_users
    alice = c["alice"]
    admin_rules = [r for r in app.url_map.iter_rules() if getattr(app.view_functions[r.endpoint], "admin_only", False)]
    names = {r.endpoint for r in admin_rules}
    # the plan's admin-only areas that exist as routes here: users, audit log, scan limits, global evaluation runs,
    # condition D on study findings, target approval and AI proposals
    assert {"admin_users", "admin_user_action", "admin_user_edit", "admin_audit", "admin_scan_settings", "evaluation_run",
            "finding_rag", "targets_decide", "scan_proposal"} <= names, names
    tok = _csrf(alice, "/account")
    for r in admin_rules:
        url = re.sub(r"<(?:\w+:)?\w+>", "1", r.rule)
        for m in sorted((r.methods or set()) - {"HEAD", "OPTIONS"}):
            resp = alice.get(url) if m == "GET" else alice.open(url, method=m, data={"csrf": tok})
            assert resp.status_code == 403, (m, url, resp.status_code)
    forbidden = auth.connect(users).execute("SELECT COUNT(*) FROM audit WHERE event = 'forbidden' AND username = 'alice'").fetchone()[0]
    assert forbidden >= len(admin_rules)                                            # each refusal is audited


def test_every_route_that_takes_an_id_checks_ownership_or_is_admin_only(two_users):
    app, _, _ = two_users
    unchecked = []
    for r in app.url_map.iter_rules():
        if not r.arguments or r.endpoint == "static":
            continue
        view = app.view_functions[r.endpoint]
        if getattr(view, "admin_only", False):
            continue
        src = inspect.getsource(inspect.unwrap(view))
        if "require_owner_or_admin" not in src and "scan_and_finding" not in src:
            unchecked.append(r.rule)
    # /findings/<fid> is the frozen study (one shared, read-only set, no owner); everything else must check
    assert unchecked == ["/findings/<fid>"], unchecked


def test_roles_are_admin_and_user_and_old_viewer_databases_migrate(tmp_path):
    db = tmp_path / "old.db"
    old = sqlite3.connect(db)
    old.executescript(auth.SCHEMA.replace("CHECK (role IN ('admin', 'user'))", "CHECK (role IN ('admin', 'viewer'))"))
    old.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('v', 'h', 'viewer', 'now')")
    old.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('a', 'h', 'admin', 'now')")
    old.commit()
    old.close()
    conn = auth.connect(db)
    assert dict(conn.execute("SELECT username, role FROM users").fetchall()) == {"v": "user", "a": "admin"}
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE users SET role = 'viewer' WHERE username = 'v'")
    assert auth.connect(db).execute("PRAGMA user_version").fetchone()[0] == 1       # runs once
    auth.create_user(conn, "w", PW, "viewer", must_change=False)                     # old name still accepted
    assert auth.get_user(conn, "w")["role"] == "user"
    with pytest.raises(ValueError):
        auth.create_user(conn, "x", PW, "superuser")
    u = auth.get_user(conn, "w")
    assert auth.edit_user(conn, u, role="admin", by="a") == ["role user -> admin"]
