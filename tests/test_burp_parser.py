from pathlib import Path

from triage.parsers import burp

FIXTURE = Path(__file__).parent / "fixtures" / "burp_saved_items.xml"


def test_fr2_items_split_into_findings_and_verification():
    new, verif = burp.load_saved_items(FIXTURE)
    assert len(new) == 2 and len(verif) == 1
    assert verif[0].finding_id == "zap-40018-PLACEHOLDER"
    assert "SQLITE_ERROR" in verif[0].response


def test_comment_fields_are_used():
    new, _ = burp.load_saved_items(FIXTURE)
    sqli = next(f for f in new if f.name == "SQL Injection")
    assert sqli.cwe == 89 and sqli.parameter == "q" and sqli.source.value == "burp"
    kinds = {e.kind: e.text for e in sqli.evidence}
    assert kinds["request_line"].startswith("GET /rest/products/search")
    assert "SQLITE_ERROR" in kinds["response_body_excerpt"]
    assert "Host: 127.0.0.1:3000" in kinds["request_headers"]


def test_plain_comment_becomes_name_and_body_is_kept():
    new, _ = burp.load_saved_items(FIXTURE)
    login = next(f for f in new if f.method == "POST")
    assert login.name == "Login bypass via SQL injection"
    assert any("admin@juice-sh.op'--" in e.text for e in login.evidence if e.kind == "request_body")


def test_parse_comment_and_split_http():
    assert burp.parse_comment("a=1; b = two") == {"a": "1", "b": "two"}
    assert burp.parse_comment("just a name") == {"name": "just a name"}
    assert burp.split_http("H: 1\n\nbody") == ("H: 1", "body")
