import json
from pathlib import Path

from triage.parsers import zap

FIXTURE = Path(__file__).parent / "fixtures" / "zap_sample_plus.json"


def load():
    data = json.loads(FIXTURE.read_text())
    return data, zap.parse_report(data)


def test_fr1_import_count_equals_export_count():
    data, findings = load()
    assert len(findings) == zap.count_instances(data) == 4


def test_fields_are_mapped():
    _, findings = load()
    sqli = next(f for f in findings if f.name == "SQL Injection")
    assert sqli.method == "GET"
    assert sqli.parameter == "q"
    assert sqli.cwe == 89
    assert sqli.scanner_risk == "High"
    assert sqli.scanner_confidence == "Low"
    assert sqli.description == "SQL injection may be possible."


def test_negative_cwe_becomes_none():
    _, findings = load()
    info = next(f for f in findings if f.name == "Modern Web Application")
    assert info.cwe is None
    assert info.scanner_risk == "Informational"


def test_evidence_is_numbered_in_order_and_skips_empty_fields():
    _, findings = load()
    sqli = next(f for f in findings if f.name == "SQL Injection")
    ids = [e.id for e in sqli.evidence]
    assert ids == [f"E{i}" for i in range(1, len(ids) + 1)]
    kinds = [e.kind for e in sqli.evidence]
    assert "request_body" not in kinds  # empty in the fixture
    scanner = next(e for e in sqli.evidence if e.kind == "scanner_evidence")
    assert scanner.text == "SQLITE_ERROR"
    body = next(e for e in sqli.evidence if e.kind == "response_body_excerpt")
    assert "SQLITE_ERROR" in body.text


def test_plain_report_without_http_messages_still_imports():
    _, findings = load()
    ftp = next(f for f in findings if f.url.endswith("/ftp"))
    assert [e.kind for e in ftp.evidence] == ["request_line"]


def test_ids_are_stable_and_unique():
    _, a = load()
    _, b = load()
    assert [f.id for f in a] == [f.id for f in b]
    assert len({f.id for f in a}) == len(a)


def test_condition_a_mapping():
    _, findings = load()
    by_name = {f.name: f for f in findings}
    assert zap.condition_a_verdict(by_name["Content Security Policy (CSP) Header Not Set"]) == "genuine"
    assert zap.condition_a_verdict(by_name["SQL Injection"]) == "false_positive"  # Low confidence
