"""Module 4 acceptance: import, normalise, match and bucket a hand-built pair of 10 ZAP and 10 Burp findings.

The expected buckets below were written from the fixture design (tests/fixtures/module4/), before the
matcher was run on it. Z1..Z10 and B1..B10 are the fixture's findings in file order.
"""

import json
from pathlib import Path

import pytest

from triage import compare, normalise, uploads
from triage.parsers import upload as parse

FIX = Path(__file__).parent / "fixtures" / "module4"
ZAP_BYTES = (FIX / "zap_10.json").read_bytes()
BURP_BYTES = (FIX / "burp_10.xml").read_bytes()

# path / parameter of each fixture finding, to name them in assertions
Z = {"Z1": "Content Security Policy (CSP) Header Not Set", "Z2": "Missing Anti-clickjacking Header",
     "Z3": "Cookie No HttpOnly Flag", "Z4": "Cross-Domain Misconfiguration", "Z5": "SQL Injection",
     "Z6": 'Server Leaks Version Information via "Server" HTTP Response Header Field', "Z7": "Directory Browsing",
     "Z8": "Timestamp Disclosure - Unix", "Z9": "Information Disclosure - Suspicious Comments", "Z10": "Modern Web Application"}
B = {"B1": ("Content security policy not set", "/"), "B2": ("Frameable response (potential Clickjacking)", "/"),
     "B3": ("Cookie without HttpOnly flag set", "/rest/user/login"),
     "B4": ("Cross-origin resource sharing: arbitrary origin trusted", "/api/Products"),
     "B5": ("SQL injection", "/rest/products/search"), "B6": ("Email addresses disclosed", "/rest/admin/application-configuration"),
     "B7": ("Cross-site scripting (DOM-based)", "/search"), "B8": ("Robots.txt file", "/robots.txt"),
     "B9": ("SQL injection", "/rest/user/login"), "B10": ("Directory listing", "/ftp/")}

EXPECTED = {
    "common": {("Z1", "B1"), ("Z2", "B2"), ("Z3", "B3"), ("Z4", "B4"), ("Z5", "B5"), ("Z7", "B10")},
    "only_zap": {"Z6", "Z8", "Z9", "Z10"},
    "only_burp": {"B6", "B7", "B8", "B9"},
    "severity_differences": {"Z1", "Z2", "Z4"},          # Medium/Low, Medium/Info, Medium/Info
    "confidence_differences": {"Z3"},                     # Medium vs Tentative (Low)
    "evidence_differences": {"Z3", "Z4", "Z7"},           # both sides have evidence strings that do not overlap
    "possible_false_positives": {"B3", "Z8", "Z9", "B7", "B9"},
    "scores": {"Z1": 0.9, "Z2": 0.7, "Z3": 0.9, "Z4": 0.9, "Z5": 1.0, "Z7": 0.9},
}


@pytest.fixture(scope="module")
def sides(tmp_path_factory):
    d = tmp_path_factory.mktemp("m4")
    conn = uploads.connect(d / "u.db")
    zid = uploads.add(conn, "alice", "zap_10.json", ZAP_BYTES, d / "files")
    bid = uploads.add(conn, "alice", "burp_10.xml", BURP_BYTES, d / "files")
    zr, br = uploads.get(conn, zid), uploads.get(conn, bid)
    yield zr, br, uploads.unified(zr), uploads.unified(br)
    conn.close()


def _zkey(f):
    return next(k for k, v in Z.items() if v == f.name)


def _bkey(f):
    from urllib.parse import urlsplit
    return next(k for k, (n, p) in B.items() if n == f.name and urlsplit(f.url).path == p)


def _key(f):
    return _zkey(f) if f.engine == "zap-import" else _bkey(f)


def test_imports_are_scan_records_of_their_own_engine(sides):
    zr, br, zf, bf = sides
    assert (zr["kind"], zr["engine"], zr["n_findings"]) == ("zap_json", "zap-import", 10)
    assert (br["kind"], br["engine"], br["n_findings"]) == ("burp_issues", "burp-import", 10)
    assert len(zf) == len(bf) == 10 and {f.engine for f in zf} == {"zap-import"} and {f.engine for f in bf} == {"burp-import"}


def test_normalised_onto_one_scale_with_secrets_redacted(sides):
    _zr, _br, zf, bf = sides
    allf = zf + bf
    assert {f.severity for f in allf} <= set(normalise.SEVERITIES) and {f.confidence for f in allf} <= set(normalise.CONFIDENCES)
    z = {_zkey(f): f for f in zf}
    b = {_bkey(f): f for f in bf}
    assert (z["Z5"].severity, z["Z5"].confidence, z["Z8"].severity, z["Z8"].confidence) == ("High", "Medium", "Info", "Low")
    assert (b["B2"].severity, b["B1"].confidence, b["B2"].confidence, b["B3"].confidence) == ("Info", "High", "Medium", "Low")
    # traditional-json-plus carries the HTTP messages; cookie values never reach the unified record
    assert "GET /rest/user/login" in z["Z3"].evidence_request and "Set-Cookie: token=[redacted]" in z["Z3"].evidence_response
    assert not any("FIXTURE-SECRET" in f.evidence_request + f.evidence_response for f in allf)
    # categories: the same issue gets the same category from both tools, even with different CWEs
    assert (z["Z4"].cwe, b["B4"].cwe, z["Z4"].category, b["B4"].category) == ([264], [942], "cors", "cors")
    assert b["B8"].cwe == [] and z["Z10"].category == "other"      # no CWE given, none guessed


def test_hand_built_pair_gives_the_expected_buckets(sides):
    _zr, _br, zf, bf = sides
    cmp = compare.compare(zf, bf, "ZAP", "Burp")
    got = {
        "common": {(_zkey(p.a), _bkey(p.b)) for p in cmp.common},
        "only_zap": {_zkey(f) for f in cmp.only_a},
        "only_burp": {_bkey(f) for f in cmp.only_b},
        "severity_differences": {_zkey(p.a) for p in cmp.severity_differences},
        "confidence_differences": {_zkey(p.a) for p in cmp.confidence_differences},
        "evidence_differences": {_zkey(p.a) for p in cmp.evidence_differences},
        "possible_false_positives": {_key(f) for _s, f, _r in cmp.possible_false_positives},
        "scores": {_zkey(p.a): p.score for p in cmp.common},
    }
    assert got == EXPECTED
    assert (cmp.n_a, cmp.n_b, len(cmp.common)) == (10, 10, 6) and cmp.overlap == pytest.approx(6 / 14)
    # the same name at another endpoint does not match (B9 is "SQL injection" like B5 and Z5)
    assert "B9" in got["only_burp"]
    # the stored reasons say why a pair matched
    why = {_zkey(p.a): (p.parts, p.why) for p in cmp.common}
    assert why["Z5"][0] == compare.WEIGHTS and "evidence overlaps" in why["Z5"][1]
    assert why["Z2"][0] == {"cwe_or_category": 0.4, "endpoint": 0.3}                # parameter differs: exactly 0.7
    assert why["Z4"][1].startswith("category cors")                                   # CWE 264 vs 942, same category


@pytest.mark.parametrize("which", [2, 3])
def test_a_scan_compared_with_itself_is_100_percent_common(sides, which):
    f = sides[which]
    cmp = compare.compare(f, f)
    assert len(cmp.common) == len(f) == 10 and not cmp.only_a and not cmp.only_b and cmp.overlap == 1.0
    assert not cmp.severity_differences and not cmp.confidence_differences and not cmp.evidence_differences


def test_zap_xml_import_reads_like_the_json(sides, tmp_path):
    """A ZAP XML report of the same alerts gives the same unified findings as the JSON one."""
    from xml.sax.saxutils import escape
    data = json.loads(ZAP_BYTES)
    items = []
    for a in data["site"][0]["alerts"]:
        i = a["instances"][0]
        items.append(f"<alertitem><pluginid>{a['pluginid']}</pluginid><alert>{escape(a['alert'])}</alert><riskcode>{a['riskcode']}</riskcode>"
                     f"<confidence>{a['confidence']}</confidence><cweid>{a['cweid']}</cweid><desc>{escape(a['desc'])}</desc><instances><instance>"
                     f"<uri>{i['uri']}</uri><method>GET</method><param>{i['param']}</param><evidence>{escape(i['evidence'])}</evidence>"
                     f"</instance></instances></alertitem>")
    xml = f'<?xml version="1.0"?><OWASPZAPReport version="2.17.0"><site name="x"><alerts>{"".join(items)}</alerts></site></OWASPZAPReport>'
    kind, found = parse.parse_upload(xml.encode())
    conn = uploads.connect(tmp_path / "u.db")
    uid = uploads.add(conn, "a", "z.xml", xml.encode(), tmp_path / "f")
    xf = uploads.unified(uploads.get(conn, uid))
    cmp = compare.compare(sides[2], xf)
    assert kind == "zap_xml" and len(found) == 10 and len(cmp.common) == 10


from test_web import PW, _csrf, env, sign_in  # noqa: E402,F401


def test_compare_page_and_download_for_imports_and_scans(env):
    import io
    from triage import scanfindings, scans
    from triage.web import auth
    app, users, _ = env
    c = app.test_client()
    sign_in(c, users)
    for name, body in (("zap_10.json", ZAP_BYTES), ("burp_10.xml", BURP_BYTES)):
        r = c.post("/uploads/new", data={"csrf": _csrf(c, "/uploads"), "report": (io.BytesIO(body), name)},
                   content_type="multipart/form-data")
        assert r.status_code == 302
    assert "zap-import" in c.get("/uploads").get_data(as_text=True)
    page = c.get("/compare?mode=pick&a=upload:1&b=upload:2").get_data(as_text=True)
    assert "1. Common findings (6)" in page and "Why they match" in page and "evidence overlaps" in page
    assert "7. Possible false positives (5)" in page and "FIXTURE-SECRET" not in page
    r = c.get("/compare/download?mode=pick&a=upload:1&b=upload:2")
    data = json.loads(r.get_data(as_text=True))
    assert r.mimetype == "application/json" and len(data["common"]) == 6 and data["match_at"] == 0.7
    assert {p["score"] for p in data["common"]} == {0.7, 0.9, 1.0} and all(p["parts"] and p["why"] for p in data["common"])
    # a live scan's stored findings compare the same way (here: a scan with itself is 100% common)
    sc = scans.connect(app.config["SCANS_DB"])
    jid = scans.create_job(sc, "admin", "http://127.0.0.1:3000/", "quick", True, resolver=lambda h, p: frozenset({"127.0.0.1"}))
    scans._set(sc, jid, state="done", report_path="x", finished_at=scans._now())
    scanfindings.save(sc, jid, uploads.unified(uploads.get(uploads.connect(app.config["UPLOADS_DB"]), 1)))
    page = c.get(f"/compare?mode=pick&a=scan:{jid}&b=scan:{jid}").get_data(as_text=True)
    assert "1. Common findings (10)" in page and "100%" in page
    assert "1. Common findings (6)" in c.get(f"/compare?mode=pick&a=scan:{jid}&b=upload:2").get_data(as_text=True)
    # someone else's imports and scans cannot be compared
    uc = auth.connect(users)
    auth.create_user(uc, "bob", PW, "viewer", must_change=False)
    uc.close()
    v = app.test_client()
    sign_in(v, users, "bob")
    for q in ("a=upload:1&b=upload:2", f"a=scan:{jid}&b=scan:{jid}", "a=upload:1&b=bogus", "a=scan:1 or 1&b=scan:1"):
        assert v.get(f"/compare?mode=pick&{q}").status_code == 404           # Module 7: 404, never a hint
        assert v.get(f"/compare/download?mode=pick&{q}").status_code == 404
    assert v.get("/compare?mode=pick").status_code == 302                     # nothing chosen yet: back to the form
    # the study comparison still works on the unified format
    assert "OWASP ZAP" in c.get("/compare").get_data(as_text=True)
    assert c.get("/compare/download").status_code == 200


def test_old_upload_rows_get_an_engine(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.executescript(uploads.SCHEMA)
    c.execute("INSERT INTO uploads (uploaded_at, username, filename, sha256, kind, size, n_findings, path, findings_json) "
              "VALUES ('t', 'a', 'f', 's', 'burp_items', 1, 0, 'p', '[]')")
    c.execute("PRAGMA user_version = 2")
    c.commit()
    c.close()
    c = uploads.connect(p)
    assert c.execute("SELECT engine FROM uploads").fetchone()[0] == "burp-import"


def test_cwe_lookup_table():
    cases = {"SQL injection": 89, "Cross-site scripting (reflected)": 79, "Frameable response (potential Clickjacking)": 1021,
             "Cookie without HttpOnly flag set": 1004, "TLS cookie without secure flag set": 614, "Directory listing": 548,
             "Open redirection (reflected)": 601, "Content security policy not set": 693, "nginx Version with Known Vulnerabilities": 1395,
             "Server Leaks Version Information": 497, "Cross-origin resource sharing": 942, "Robots.txt file": None, "": None}
    assert {k: normalise.cwe_for_name(k) for k in cases} == cases
    assert normalise.severity("Information") == "Info" and normalise.severity("critical") == "Critical" and normalise.severity("x") is None
    assert normalise.confidence("Tentative") == "Low" and normalise.confidence("4") == "High" and normalise.confidence(None) is None
