"""Per-user ownership, edit user, and downloads."""

import io

import pytest

from triage import export, levels, scans, uploads
from triage.web import auth
from test_scans import LAB, FakeZap, res  # noqa: F401
from test_uploads import ZAP_XML, burp_issues, post_file
from test_web import PW, _csrf, env, sign_in  # noqa: F401


@pytest.fixture
def app2(env, tmp_path):
    app, users, reg = env
    app.config["UPLOADS_DB"] = str(tmp_path / "u.db")
    app.config["UPLOADS_DIR"] = str(tmp_path / "files")
    app.config["SCANS_DB"] = str(tmp_path / "s.db")
    uc = auth.connect(users)
    for n in ("alice", "bob"):
        auth.create_user(uc, n, PW, "viewer", must_change=False)
    uc.close()
    return app, users, reg


def client(app, users, name):
    c = app.test_client()
    sign_in(c, users, name)
    return c


def test_users_see_only_their_own_uploads(app2):
    app, users, _ = app2
    alice, bob, admin = (client(app, users, n) for n in ("alice", "bob", "admin"))
    assert post_file(alice, ZAP_XML, "alice.xml").status_code == 302
    assert post_file(bob, burp_issues(), "bob.xml").status_code == 302
    assert "alice.xml" in alice.get("/uploads").get_data(as_text=True)
    assert "bob.xml" not in alice.get("/uploads").get_data(as_text=True)
    assert alice.get("/uploads/2").status_code == 404                    # bob's, looks like it does not exist
    assert alice.get("/uploads/2/findings.csv").status_code == 404
    assert alice.post("/uploads/2/delete", data={"csrf": _csrf(alice, "/uploads")}).status_code == 404
    both = admin.get("/uploads").get_data(as_text=True)
    assert "alice.xml" in both and "bob.xml" in both
    assert admin.get("/uploads/1").status_code == 200
    assert alice.get("/compare?mode=pick&a=upload:1&b=upload:2").status_code == 404   # cannot compare someone else's (404, not a hint)
    post_file(alice, ZAP_XML, "alice2.xml")
    assert alice.get("/compare?mode=pick&a=upload:1&b=upload:3").status_code == 200


def test_delete_own_upload_removes_file_when_unused(app2, tmp_path):
    app, users, _ = app2
    alice = client(app, users, "alice")
    post_file(alice, ZAP_XML, "a.xml")
    post_file(alice, ZAP_XML, "b.xml")           # same content, same stored file
    files = list((tmp_path / "files").glob("*.report"))
    assert len(files) == 1
    alice.post("/uploads/1/delete", data={"csrf": _csrf(alice, "/uploads")})
    assert files[0].exists()
    alice.post("/uploads/2/delete", data={"csrf": _csrf(alice, "/uploads")})
    assert not files[0].exists()


def test_upload_quota(app2, monkeypatch):
    app, users, _ = app2
    monkeypatch.setattr(uploads, "MAX_PER_USER", 1)
    alice = client(app, users, "alice")
    post_file(alice, ZAP_XML, "a.xml")
    post_file(alice, burp_issues(), "b.xml")
    assert "you already have 1 uploads" in alice.get("/uploads").get_data(as_text=True)


def test_scan_history_is_per_user_and_viewers_cannot_start(app2):
    app, users, _ = app2
    c = scans.connect(app.config["SCANS_DB"])
    scans.create_job(c, "alice", LAB, "quick", True, resolver=res("127.0.0.1"))
    c.close()
    alice, bob, admin = (client(app, users, n) for n in ("alice", "bob", "admin"))
    assert "Quick scan" in alice.get("/scans").get_data(as_text=True).split("History")[1]
    assert "No scans yet" in bob.get("/scans").get_data(as_text=True)
    assert alice.get("/scans/1").status_code == 200
    assert bob.get("/scans/1").status_code == 404
    assert admin.get("/scans/1").status_code == 200


def test_edit_user(app2):
    app, users, _ = app2
    admin = client(app, users, "admin")
    alice = client(app, users, "alice")
    post_file(alice, ZAP_XML, "a.xml")
    uc = auth.connect(users)
    aid = auth.get_user(uc, "alice")["id"]
    me = auth.get_user(uc, "admin")["id"]
    tok = lambda: _csrf(admin, f"/admin/users/{aid}/edit")  # noqa: E731
    assert admin.get(f"/admin/users/{aid}/edit").status_code == 200
    admin.post(f"/admin/users/{aid}/edit", data={"csrf": tok(), "username": "alice.b", "role": "viewer"})
    assert auth.get_user(uc, "alice.b") is not None
    assert "a.xml" in client(app, users, "alice.b").get("/uploads").get_data(as_text=True)   # ownership followed the rename
    admin.post(f"/admin/users/{aid}/edit", data={"csrf": tok(), "username": "bob", "role": "viewer"})   # duplicate
    assert auth.get_user(uc, "alice.b") is not None
    admin.post(f"/admin/users/{aid}/edit", data={"csrf": tok(), "username": "bad name!", "role": "viewer"})
    assert auth.get_user(uc, "alice.b") is not None
    admin.post(f"/admin/users/{me}/edit", data={"csrf": _csrf(admin, f"/admin/users/{me}/edit"), "username": "admin", "role": "viewer"})
    assert auth.get_user(uc, "admin")["role"] == "admin"                      # cannot demote yourself
    admin.post(f"/admin/users/{aid}/edit", data={"csrf": tok(), "username": "alice.b", "role": "admin"})
    assert auth.get_user(uc, "alice.b")["role"] == "admin"
    events = [e["event"] for e in auth.recent_audit(uc)]
    assert "user_edited" in events
    with pytest.raises(ValueError, match="last active admin"):
        solo = auth.connect(users.parent / "solo.db")
        auth.create_user(solo, "only", PW, "admin", must_change=False)
        auth.edit_user(solo, auth.get_user(solo, "only"), role="viewer", by="x")
    assert client(app, users, "bob").get(f"/admin/users/{aid}/edit").status_code == 403


def test_role_change_ends_sessions(app2):
    app, users, _ = app2
    bob = client(app, users, "bob")
    uc = auth.connect(users)
    auth.edit_user(uc, auth.get_user(uc, "bob"), role="admin", by="t")
    assert bob.get("/uploads").status_code == 302          # signed out


def test_csv_formula_injection_guard():
    assert export.safe_cell("=1+1") == "'=1+1"
    assert export.safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert export.safe_cell("-2") == "'-2"
    assert export.safe_cell("plain") == "plain"
    assert export.safe_cell(None) == ""


def test_triage_downloads(app2):
    app, users, _ = app2
    c = client(app, users, "alice")
    md = c.get("/triage/download?src=C&fmt=md")
    assert md.status_code == 200 and "attachment" in md.headers["Content-Disposition"]
    text = md.get_data(as_text=True)
    assert "# Triage summary" in text and "Executive summary" in text and "Confirmed" in text
    csv_ = c.get("/triage/download?src=B&fmt=csv")
    assert csv_.status_code == 200 and csv_.mimetype == "text/csv"
    assert csv_.get_data(as_text=True).splitlines()[0].startswith("finding_id,name")
    assert c.get("/triage/download?src=zzz&fmt=zzz").status_code == 200
    d = client(app, users, "admin").get("/uploads").status_code
    assert d == 200
