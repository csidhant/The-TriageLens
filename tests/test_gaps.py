"""Related findings, migrations, scan history filters, charts and the HTML download."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from triage import compare, export, levels, migrate, scans, uploads
from triage.schema import Finding, SourceTool
from test_ownership import app2, client  # noqa: F401
from test_scans import LAB, res
from test_uploads import ZAP_XML, post_file
from test_web import env  # noqa: F401


def f(i, url="http://127.0.0.1:3000/rest/products/search", name="SQL Injection", cwe=89, param="q"):
    return Finding(id=i, source=SourceTool.ZAP, name=name, url=url, cwe=cwe, parameter=param)


def test_related_findings():
    a = f("a")
    others = [a, f("b", param="id"), f("c", url="http://127.0.0.1:3000/other", param="x"), f("d", url="http://127.0.0.1:3000/other", cwe=None, param="z"),
              f("e", name="Missing CSP header", cwe=693, param="")]
    got = compare.related(a, others)
    ids = [o.id for o, _s, _w in got]
    assert ids == ["b", "c"] and "a" not in ids                    # self, other categories and weak matches left out
    assert got[0][1] > got[1][1] and "same endpoint" in got[0][2]


def test_migrations(tmp_path):
    c = sqlite3.connect(tmp_path / "m.db")
    steps = [["CREATE TABLE t (a INT)"], ["ALTER TABLE t ADD COLUMN b INT"]]
    assert migrate.migrate(c, steps[:1]) == 1 and migrate.version(c) == 1
    assert migrate.migrate(c, steps) == 2 and migrate.version(c) == 2
    c.execute("INSERT INTO t (a, b) VALUES (1, 2)")
    assert migrate.migrate(c, steps) == 2                                # idempotent
    with pytest.raises(RuntimeError, match="newer"):
        migrate.migrate(c, steps[:1])
    bad = [["CREATE TABLE u (a INT)"], ["CREATE TABLE u (a INT)"]]    # second step fails
    d = sqlite3.connect(tmp_path / "n.db")
    with pytest.raises(sqlite3.Error):
        migrate.migrate(d, bad)
    assert migrate.version(d) == 1                                          # step 1 kept, step 2 rolled back


def test_real_databases_are_versioned_and_old_ones_upgrade(tmp_path):
    old = sqlite3.connect(tmp_path / "old.db")
    old.executescript(scans.SCHEMA)
    old.commit()
    old.close()
    c = scans.connect(tmp_path / "old.db")                   # a v0 file made before migrations existed
    assert migrate.version(c) == len(scans.MIGRATIONS) == 7          # 3: targets; 4: findings, proposals; 5: settings; 6: AI analyses, verifications; 7: scope, logins, schedules
    assert migrate.version(uploads.connect(tmp_path / "u.db")) == len(uploads.MIGRATIONS)


def test_history_filters_and_duration(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    lim = scans.Limits(max_per_user_per_hour=99, cooldown_s=0)
    ids = []
    for who in ("alice", "bob", "alice"):
        j = scans.create_job(c, who, LAB, "quick", True, limits=lim, resolver=res("127.0.0.1"))
        scans._set(c, j, state="done" if len(ids) < 2 else "failed", started_at="2026-12-01T10:00:00+00:00", finished_at="2026-12-01T10:02:05+00:00")
        ids.append(j)
    assert len(scans.history(c)) == 3
    assert len(scans.history(c, owner="alice")) == 2
    assert len(scans.history(c, state="failed")) == 1
    assert len(scans.history(c, user="bob")) == 1
    assert len(scans.history(c, target="127.0.0")) == 3 and scans.history(c, target="evil") == []
    assert scans.history(c, target="%") == []                                   # wildcards are escaped
    assert scans.duration_s(scans.job(c, ids[0])) == 125
    assert scans.duration_s({"started_at": None, "finished_at": None}) is None


def test_pages_with_new_parts(app2):
    app, users, _ = app2
    admin = client(app, users, "admin")
    page = admin.get("/findings/zap-1").get_data(as_text=True)
    assert admin.get("/findings/zap-1").status_code == 200
    post_file(admin, ZAP_XML, "z.xml")
    assert "Findings by scanner risk" in admin.get("/uploads/1").get_data(as_text=True)
    sc = admin.get("/scans?state=failed&target=%25&user=alice").get_data(as_text=True)
    assert "Duration" in sc and "No scans match these filters." in sc
    assert admin.get("/scans?state=<x>").status_code == 200


def test_html_download_is_escaped_and_self_contained(app2):
    app, users, _ = app2
    c = client(app, users, "alice")
    r = c.get("/triage/download?src=C&fmt=html")
    assert r.status_code == 200 and r.mimetype == "text/html" and "attachment" in r.headers["Content-Disposition"]
    text = r.get_data(as_text=True)
    assert "<script" not in text.lower() and "Executive summary" in text
    evil = levels.Row(finding=f("x", name="<script>alert(1)</script>"), category="c", ai_level="Likely", final="Likely",
                      decided_by="AI interpretation", manual_label=None, confidence=0.9)
    html = export.summary_html(levels.summarise([evil], "<b>src</b>"), [evil], "<b>src</b>", "<i>me</i>")
    assert "<script>" not in html and "&lt;script&gt;" in html and "&lt;b&gt;src" in html
