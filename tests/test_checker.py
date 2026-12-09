from triage.checker import check
from triage.schema import Evidence, Finding, Quotation, SourceTool, TriageOutput

F = Finding(id="f", source=SourceTool.ZAP, name="SQLi", url="http://h/x",
            evidence=[Evidence(id="E1", kind="request_line", text="GET /x?q='("),
                      Evidence(id="E2", kind="response_body_excerpt",
                               text="<h2>500 Error: SQLITE_ERROR:\n   near \"(\": syntax error</h2>")])


def out(cited, quotes):
    return TriageOutput(verdict="genuine", explanation="e", cited_evidence=cited,
                        quotations=[Quotation(evidence_id=i, text=t) for i, t in quotes],
                        validation_step="v", remediation="r", confidence=0.8)


def test_correct_output_passes():
    r = check(F, out(["E1", "E2"], [("E2", "SQLITE_ERROR: near \"(\": syntax error")]))
    assert r.passed and r.failures == 0 and r.n_cited == 2 and r.n_quotes == 1


def test_whitespace_reflow_is_allowed():
    assert check(F, out(["E2"], [("E2", "SQLITE_ERROR:   near")])).passed


def test_planted_fake_id():
    r = check(F, out(["E1", "E7"], []))
    assert r.unknown_ids == ["E7"] and not r.passed


def test_planted_quote_from_wrong_field():
    r = check(F, out(["E1"], [("E1", "SQLITE_ERROR")]))
    assert len(r.quotes_not_found) == 1


def test_planted_one_character_change():
    r = check(F, out(["E2"], [("E2", "SQLITE_ERR0R")]))
    assert len(r.quotes_not_found) == 1


def test_planted_quote_with_unknown_id_and_case_change():
    r = check(F, out([], [("E9", "anything"), ("E2", "sqlite_error")]))
    assert r.quote_unknown_ids == ["E9"] and len(r.quotes_not_found) == 1
    assert r.failures == 2 and r.failure_rate == 1.0


def test_empty_quote_fails():
    assert not check(F, out(["E2"], [("E2", "   ")])).passed


def test_no_citations_has_zero_rate():
    r = check(F, out([], []))
    assert r.passed and r.failure_rate == 0.0
