"""Uploaded reports: format detection, safety refusals, storage, and the web routes."""

import base64
import io
import json
from pathlib import Path

import pytest

from triage import uploads
from triage.parsers import upload as up
from test_web import PW, _csrf, env, sign_in  # noqa: F401
from triage.web import auth

FIX = Path(__file__).parent / "fixtures"

ZAP_XML = b"""<?xml version="1.0"?><OWASPZAPReport><site name="http://127.0.0.1:3000"><alerts>
<alertitem><pluginid>10038</pluginid><alert>CSP Header Not Set</alert><riskcode>2</riskcode><confidence>3</confidence>
<cweid>693</cweid><desc>&lt;p&gt;No CSP&lt;/p&gt;</desc><instances><instance><uri>http://127.0.0.1:3000/</uri><method>GET</method><param></param>
<evidence></evidence></instance><instance><uri>http://127.0.0.1:3000/a</uri><method>GET</method></instance></instances></alertitem>
</alerts></site></OWASPZAPReport>"""


def burp_issues():
    req = base64.b64encode(b"GET /rest/products/search?q=a HTTP/1.1\r\nHost: x\r\n\r\n").decode()
    resp = base64.b64encode(b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\nSQLITE_ERROR near").decode()
    return f"""<?xml version="1.0"?><issues burpVersion="2024"><issue><serialNumber>1</serialNumber><type>1049088</type>
<name>SQL injection</name><host ip="127.0.0.1">http://127.0.0.1:3000</host><path>/rest/products/search</path><location>/rest/products/search [q parameter]</location>
<severity>High</severity><confidence>Firm</confidence><issueBackground>&lt;p&gt;Background text&lt;/p&gt;</issueBackground>
<issueDetail>The q parameter appears vulnerable</issueDetail><vulnerabilityClassifications>&lt;li&gt;CWE-89&lt;/li&gt;</vulnerabilityClassifications>
<requestresponses><requestresponse><request base64="true">{req}</request><response base64="true">{resp}</response></requestresponse></requestresponses>
</issue></issues>""".encode()


def test_detects_and_parses_every_format():
    zj = (FIX / "zap_sample_plus.json").read_bytes()
    k, f = up.parse_upload(zj)
    assert k == "zap_json" and f
    k, f = up.parse_upload(ZAP_XML)
    assert k == "zap_xml" and len(f) == 2 and f[0].cwe == 693 and f[0].scanner_risk == "Medium"
    k, f = up.parse_upload(burp_issues())
    assert k == "burp_issues" and f[0].source.value == "burp" and f[0].cwe == 89
    assert f[0].scanner_risk == "High" and f[0].scanner_confidence == "Medium" and f[0].parameter == "q"
    assert any("SQLITE_ERROR" in e.text for e in f[0].evidence)
    k, f = up.parse_upload((FIX / "burp_saved_items.xml").read_bytes())
    assert k == "burp_items"


@pytest.mark.parametrize("data,why", [
    (b"", "empty"), (b"not a report", "not an XML"), (b'{"a": 1}', "not a ZAP"), (b"{broken", "JSON"),
    (b"<root><x/></root>", "unrecognised"), (b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><issues/>", "ENTITY"),
    (b"<?xml version='1.0'?><!DOCTYPE issues SYSTEM 'http://evil/x.dtd'><issues/>", "external DTD"),
    (b"<issues><issue>", "could not be read"),
])
def test_refusals(data, why):
    with pytest.raises(up.UploadError, match=why):
        up.parse_upload(data)


def test_size_and_count_caps(monkeypatch):
    with pytest.raises(up.UploadError, match="larger"):
        up.parse_upload(b" " * (up.MAX_BYTES + 1))
    monkeypatch.setattr(up, "MAX_FINDINGS", 1)
    with pytest.raises(up.UploadError, match="more than"):
        up.parse_upload(ZAP_XML)


def test_filename_cleaning():
    assert uploads.safe_name("../../etc/passwd") == "passwd"
    assert uploads.safe_name("a<b>.json") == "a_b_.json"
    assert uploads.safe_name("") == "report"


def post_file(c, data, name="r.xml", path="/uploads/new"):
    return c.post(path, data={"csrf": _csrf(c, "/uploads"), "report": (io.BytesIO(data), name)}, content_type="multipart/form-data")


def test_upload_routes(env, tmp_path):
    app, users, reg = env
    app.config["UPLOADS_DB"] = str(tmp_path / "u.db")
    app.config["UPLOADS_DIR"] = str(tmp_path / "files")
    regbytes = Path(reg).read_bytes()
    c = app.test_client()
    assert c.get("/uploads").status_code == 302
    sign_in(c, users)
    assert "Upload a report" in c.get("/uploads").get_data(as_text=True)
    r = post_file(c, ZAP_XML, "../x<y>.xml")
    assert r.status_code == 302 and r.headers["Location"].endswith("/uploads/1")
    page = c.get("/uploads/1").get_data(as_text=True)
    assert "CSP Header Not Set" in page and "x_y_.xml" in page
    post_file(c, burp_issues(), "burp.xml")
    assert post_file(c, b"<!DOCTYPE x [<!ENTITY a 'b'>]><issues/>").status_code == 302
    assert "ENTITY" in c.get("/uploads").get_data(as_text=True)
    cmp = c.get("/compare?mode=pick&a=upload:1&b=upload:2")
    assert cmp.status_code == 200 and "x_y_.xml" in cmp.get_data(as_text=True)
    assert c.get("/compare?mode=pick&a=upload:1&b=upload:99").status_code == 404
    assert c.get("/uploads/99").status_code == 404
    uc = auth.connect(users)
    ev = [e["event"] for e in auth.recent_audit(uc)]
    assert "upload" in ev and "upload_refused" in ev
    assert Path(reg).read_bytes() == regbytes            # the study register is untouched
    big = c.post("/login", data={"csrf": _csrf(c, "/uploads"), "username": "a" * 70000, "password": "x"})
    assert big.status_code == 413                          # large bodies only allowed on the upload route


