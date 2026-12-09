from triage.dedup import dedup_key, merge, normalise_path
from triage.schema import Evidence, Finding, SourceTool


def mk(id, url, *, param="", cwe=None, name="X", method="GET", source=SourceTool.ZAP, n_ev=1):
    ev = [Evidence(id=f"E{i+1}", kind="k", text="t") for i in range(n_ev)]
    return Finding(id=id, source=source, name=name, url=url, method=method, parameter=param, cwe=cwe, evidence=ev)


def test_normalise_path():
    assert normalise_path("http://juice-shop:3000/api/Users/12?x=1") == "/api/Users/{id}"
    assert normalise_path("http://127.0.0.1:3000/api/Users/7/") == "/api/Users/{id}"
    assert normalise_path("http://h/rest/basket/0b8e6f1c-3f2a-4c1d-9e8f-1a2b3c4d5e6f") == "/rest/basket/{id}"
    assert normalise_path("http://h/") == "/"
    assert normalise_path("http://h/Api/users") != normalise_path("http://h/api/users")


def test_fr3_known_duplicates_merged_distinct_kept():
    fs = [
        mk("a", "http://juice-shop:3000/api/Users/1", param="id", cwe=639),
        mk("b", "http://127.0.0.1:3000/api/Users/2", param="id", cwe=639, source=SourceTool.BURP, n_ev=4),
        mk("c", "http://juice-shop:3000/api/Users/1", param="id", cwe=89),       # different CWE
        mk("d", "http://juice-shop:3000/api/Users/1", param="id", cwe=639, method="POST"),
        mk("e", "http://juice-shop:3000/", name="Header A"),
        mk("f", "http://juice-shop:3000/", name="Header B"),                       # no CWE, other name
    ]
    kept, merged = merge(fs)
    assert merged == 1
    ids = {f.id for f in kept}
    assert ids == {"b", "c", "d", "e", "f"}  # b has more evidence, so it is kept
    assert next(f for f in kept if f.id == "b").merged_ids == ["a"]


def test_tie_prefers_first_seen():
    kept, _ = merge([mk("x", "http://h/a", cwe=1), mk("y", "http://h/a", cwe=1)])
    assert kept[0].id == "x" and kept[0].merged_ids == ["y"]


def test_key_fields():
    assert dedup_key(mk("a", "http://h/p?q=1", param="q", cwe=79, method="get")) == ("GET", "/p", "q", "CWE-79")
