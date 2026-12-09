import re

from triage import prompts
from triage.schema import Evidence, Finding, SourceTool

F = Finding(id="f", source=SourceTool.ZAP, name="SQL Injection", description="desc", url="http://h/x",
            parameter="q", cwe=89,
            evidence=[Evidence(id="E1", kind="request_line", text="GET /x"),
                      Evidence(id="E2", kind="scanner_evidence", text="SQLITE_ERROR")])


def test_same_system_prompt_for_both_conditions():
    assert prompts.build("B", F)[0] == prompts.build("C", F)[0]


def test_b_has_no_evidence_and_c_has_all():
    _, b = prompts.build("B", F)
    _, c = prompts.build("C", F)
    assert not re.search(r"\[E\d+\]", b) and "SQLITE_ERROR" not in b
    assert "[E1]" in c and "[E2]" in c and "SQLITE_ERROR" in c


def test_shared_header():
    _, b = prompts.build("B", F)
    _, c = prompts.build("C", F)
    header = b.split("\n\n")[0]
    assert c.startswith(header) and "CWE: 89" in header and "Parameter: q" in header
