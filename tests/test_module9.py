"""Module 9: scan history search, filters, pagination and "compare with the previous scan of this target".

Acceptance (build plan): the filters run server-side and are covered by ownership tests. Every filter, alone and
combined, is run as a user and must never return another user's scan; the same holds through the web page,
whatever the query string says.
"""

import itertools

import pytest

from triage import scanfindings, scanhistory, scans
from triage.web import auth
from test_web import PW, env, sign_in  # noqa: F401

JS, DV = "http://127.0.0.1:3000/", "http://127.0.0.1:4280/"


def _job(conn, user, origin, profile, state, day, findings=(), report=True, error=None):
    cur = conn.execute(
        "INSERT INTO scan_jobs (created_at, username, origin, profile, state, report_path, error, started_at, finished_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (f"{day}T10:00:00+00:00", user, origin, profile, state, "x.json" if report else None, error,
         f"{day}T10:00:01+00:00", f"{day}T10:05:00+00:00"))
    conn.commit()
    jid = cur.lastrowid
    scanfindings.save(conn, jid, [scanfindings.ScanFinding(eng, "r" + str(i), f"{eng} {sev}", "other", origin + str(i), sev, "High")
                                  for i, (eng, sev) in enumerate(findings)])
    return jid


@pytest.fixture
def hist(env, tmp_path):
    app, users, _ = env
    app.config.update(SCANS_DB=str(tmp_path / "s.db"), UPLOADS_DB=str(tmp_path / "u.db"), UPLOADS_DIR=str(tmp_path / "f"))
    uc = auth.connect(users)
    for n in ("alice", "bob"):
        auth.create_user(uc, n, PW, "user", must_change=False)
    uc.close()
    c = scans.connect(app.config["SCANS_DB"])
    ids = {
        "a1": _job(c, "alice", JS, "quick", "done", "2026-12-01", [("zap", "High"), ("builtin", "Low")]),
        "a2": _job(c, "alice", DV, "full", "failed", "2026-12-03", report=False, error="ZAP did not answer"),
        "b1": _job(c, "bob", JS, "quick", "done", "2026-12-04", [("zap", "Critical")], error="bob-only-text"),
        "a3": _job(c, "alice", JS, "quick", "done", "2026-12-05", [("zap", "Informational")]),  # an older spelling
    }
    return app, users, c, ids


def _ids(rows):
    return {r["id"] for r in rows}


def run(c, owner, **kw):
    f = scanhistory.Filters(**kw)
    return _ids(scanhistory.search(c, owner, f)[0])


def test_each_filter_returns_the_right_rows(hist):
    _, _, c, i = hist
    assert run(c, "alice") == {i["a1"], i["a2"], i["a3"]}
    assert run(c, None) == set(i.values())
    assert run(c, "alice", state="failed") == {i["a2"]}
    assert run(c, "alice", target="4280") == {i["a2"]}
    assert run(c, "alice", engine="builtin") == {i["a1"]}
    assert run(c, "alice", engine="zap") == {i["a1"], i["a3"]}
    assert run(c, "alice", severity="High") == {i["a1"]}
    assert run(c, "alice", severity="Info") == {i["a3"]}                    # "Informational" counts as Info
    assert run(c, None, severity="Critical") == {i["b1"]}
    assert run(c, "alice", date_from="2026-12-02", date_to="2026-12-05") == {i["a2"], i["a3"]}   # "to" includes the day
    assert run(c, "alice", date_to="2026-12-01") == {i["a1"]}
    assert run(c, "alice", q="full") == {i["a2"]} and run(c, "alice", q="did not answer") == {i["a2"]}
    assert run(c, "alice", q=f"#{i['a3']}") == {i["a3"]}
    assert run(c, None, user="bob") == {i["b1"]}
    assert run(c, "alice", q="100%_") == set()                              # LIKE wildcards are escaped


def test_no_filter_combination_shows_a_user_another_users_scan(hist):
    _, _, c, i = hist
    options = {"q": ["", "bob", "bob-only-text", f"#{i['b1']}", "quick"], "state": ["", "done"],
               "severity": ["", "Critical"], "engine": ["", "zap"], "target": ["", "3000"], "user": ["", "bob"],
               "date_from": ["", "2026-12-04"]}
    keys = list(options)
    for combo in itertools.product(*options.values()):
        got = run(c, "alice", **dict(zip(keys, combo)))
        assert i["b1"] not in got, combo
        assert run(c, "bob", **dict(zip(keys, combo))) <= {i["b1"]}, combo


def test_parse_validates_every_value():
    f = scanhistory.parse({"state": "done", "severity": "Extreme", "engine": "burp", "from": "2026-13-01",
                           "to": "2026-12-01", "user": "bob", "q": "x" * 500}, is_admin=False)
    assert f.state == "done" and f.severity == "" and f.engine == "" and f.date_from == "" and f.user == ""
    assert set(f.ignored) == {"severity", "engine", "from", "user"} and len(f.q) == 100
    f = scanhistory.parse({"from": "2026-12-05", "to": "2026-12-01", "user": "bob"}, is_admin=True)
    assert f.user == "bob" and f.date_to == "" and "to" in f.ignored          # a reversed range drops "to"
    assert scanhistory.page_of({"page": "-3"}) == 1 and scanhistory.page_of({"page": "2"}) == 2


def test_pagination_is_server_side_and_clamped(hist):
    _, _, c, i = hist
    for n in range(30):
        _job(c, "alice", JS, "quick", "done", "2026-12-06")
    rows, total, page = scanhistory.search(c, "alice", scanhistory.Filters(), 1)
    assert total == 33 and len(rows) == 25 and page == 1
    rows2, _, page = scanhistory.search(c, "alice", scanhistory.Filters(), 2)
    assert len(rows2) == 8 and page == 2 and not _ids(rows) & _ids(rows2)
    assert scanhistory.search(c, "alice", scanhistory.Filters(), 99)[2] == 2


def test_history_page_as_user_and_admin(hist):
    app, users, c, i = hist
    for n in range(30):
        _job(c, "alice", JS, "quick", "done", "2026-12-06")
    alice = app.test_client()
    sign_in(alice, users, "alice")
    page = alice.get("/scans").get_data(as_text=True)
    assert "33 scans" in page and "page 1 of 2" in page and "style=" not in page
    assert "/scans?page=2" in page
    # page 2 keeps the filters in its links
    page = alice.get("/scans?state=done&target=3000&page=1").get_data(as_text=True)
    assert "32 scans match" in page and "page=2" in page and "state=done" in page and "target=3000" in page
    # whatever the query string says, bob's scan never appears for alice
    for qs in ("user=bob", "q=bob", f"q=%23{i['b1']}", "severity=Critical", "target=3000&user=bob"):
        page = alice.get(f"/scans?{qs}").get_data(as_text=True)
        assert f'href="/scans/{i["b1"]}"' not in page and "bob-only-text" not in page, qs
    assert "Ignored invalid filter value(s): user" in alice.get("/scans?user=bob").get_data(as_text=True)
    assert "No scans match these filters." in alice.get("/scans?severity=Critical").get_data(as_text=True)
    admin = app.test_client()
    sign_in(admin, users, "admin")
    page = admin.get("/scans?user=bob").get_data(as_text=True)
    assert f'href="/scans/{i["b1"]}"' in page and "1 scan matches" in page


def test_previous_scan_of_the_target_is_owner_scoped_and_compares(hist):
    app, users, c, i = hist
    a3 = scans.job(c, i["a3"])
    assert scanhistory.previous(c, a3, "alice")["id"] == i["a1"]          # bob's b1 is newer but not alice's
    assert scanhistory.previous(c, a3, None)["id"] == i["b1"]             # admins: any user's scan
    assert scanhistory.previous(c, scans.job(c, i["a1"]), "alice") is None
    assert scanhistory.previous(c, scans.job(c, i["a2"]), "alice") is None  # another target
    alice = app.test_client()
    sign_in(alice, users, "alice")
    page = alice.get(f"/scans/{i['a3']}").get_data(as_text=True)
    link = f"/compare?mode=pick&amp;a=scan:{i['a1']}&amp;b=scan:{i['a3']}"
    assert link in page and "Compare with the previous scan of this target" in page
    assert alice.get(link.replace("&amp;", "&")).status_code == 200
    assert "No earlier scan of this target" in alice.get(f"/scans/{i['a1']}").get_data(as_text=True)
    assert alice.get(f"/scans/{i['b1']}").status_code == 404
    # a scan compared with itself through the same link is 100% common
    page = alice.get(f"/compare?mode=pick&a=scan:{i['a1']}&b=scan:{i['a1']}").get_data(as_text=True)
    assert "1. Common findings (2)" in page and "100%" in page


def test_target_without_scheme_gets_one_but_allowlist_still_applies(monkeypatch):
    import pytest
    from triage import scanguard
    from triage.safety import SafetyError
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:3000,127.0.0.1:8443")
    assert scanguard.normalise_target("127.0.0.1:3000") == "http://127.0.0.1:3000/"
    assert scanguard.normalise_target("127.0.0.1:8443") == "https://127.0.0.1:8443/"
    with pytest.raises(SafetyError):
        scanguard.normalise_target("example.com")
    with pytest.raises(SafetyError):
        scanguard.normalise_target("ftp://127.0.0.1:3000")
