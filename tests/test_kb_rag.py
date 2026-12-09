"""Knowledge base, retrieval and the RAG analysis path (no model needed: a fake client stands in)."""

import json
import sqlite3
from pathlib import Path

import pytest

from triage import checker, embed, kb, rag
from triage.llm import LLMResult
from triage.schema import Evidence, Finding, SourceTool, TriageOutput

SEED = Path(__file__).resolve().parents[1] / "data" / "kb" / "seed_standards_and_labs.json"


def rec(**kw):
    base = {"id": "X-1", "title": "SQL injection", "category": "SQL injection", "source": "MITRE CWE",
            "source_url": "https://cwe.mitre.org/data/definitions/89.html", "license": "CWE terms of use",
            "summary": "Untrusted input is used to build a database query.", "cwe": [89]}
    base.update(kw)
    return base


@pytest.fixture
def conn(tmp_path):
    c = kb.connect(tmp_path / "k.db")
    yield c
    c.close()


def test_validation_rules():
    assert kb.validate_record(rec())["id"] == "X-1"
    for bad in ({"license": ""}, {"source_url": "file:///etc/passwd"}, {"source_url": "javascript:x"},
                {"category": "Not a category"}, {"title": ""}, {"private": True}):
        with pytest.raises(kb.KBError):
            kb.validate_record(rec(**bad))


def test_import_reports_bad_rows_and_keeps_good(conn):
    n, problems = kb.import_records(conn, [rec(), rec(id="X-2", license=""), rec(id="X-3", title="XSS", category="Cross-site scripting")])
    assert n == 2 and len(problems) == 1 and "X-2" in problems[0]
    assert kb.stats(conn)["records"] == 2


def test_replace_source_removes_only_stale_records_and_refuses_invalid_replacement(conn):
    kb.import_records(conn, [rec(id="A"), rec(id="B")], source_file="seed.json")
    kb.import_records(conn, [rec(id="OTHER")], source_file="other.json")

    n, problems = kb.import_records(conn, [rec(id="A")], source_file="seed.json", replace_source=True)
    assert n == 1 and not problems
    assert {r.id for r in kb.records(conn)} == {"A", "OTHER"}

    n, problems = kb.import_records(conn, [rec(id="BROKEN", license="")],
                                    source_file="seed.json", replace_source=True)
    assert n == 0 and problems
    assert {r.id for r in kb.records(conn)} == {"A", "OTHER"}


def test_seed_pack_is_valid_and_attributed():
    records = json.loads(SEED.read_text())["records"]
    assert len(records) >= 40
    for r in records:
        kb.validate_record(r)
        assert r["source_url"].startswith("https://")
    by_id = {r["id"]: r for r in records}
    assert all(r["source_url"] == "https://owasp.org/Top10/2021/"
               for r in records if r["source"] == "OWASP Top 10")
    assert all("/v42/" in r["source_url"] for r in records if r["source"] == "OWASP WSTG")
    assert "CWE-613" not in by_id
    assert by_id["CWE-614"]["cwe"] == [614]  # CWE-1004 (HttpOnly) is a different weakness
    assert all(r["license"].startswith("CC BY-NC-ND 4.0") for r in records if r["source"] == "OWASP Juice Shop")
    assert by_id["CWE-1462"]["cwe"] == [1462]
    assert by_id["CWE-693"]["cwe"] == []
    assert "discouraged mapping" in by_id["CWE-693"]["summary"]


def test_search_needs_index_then_finds_sqli(conn):
    kb.import_file(conn, SEED)
    with pytest.raises(kb.KBError):
        kb.search(conn, "sql injection")
    kb.build_index(conn, embed.HashingEmbedder())
    ids = [h.record.id for h in kb.search(conn, "SQL injection in the login form", 3)]
    assert "CWE-89" in ids or "JS-SQLI" in ids
    assert kb.search(conn, "zzzz qqqq xxxx", 3) == []


def test_changed_records_invalidate_the_search_index(conn):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    old_revision = kb.content_revision(conn)
    changed = kb.read_records(SEED)
    changed[0]["summary"] += " Updated source note."
    kb.import_records(conn, changed)

    assert kb.content_revision(conn) != old_revision
    with pytest.raises(kb.KBError, match="stale or incomplete"):
        kb.load_embedder(conn)


def test_retrieval_for_finding_uses_cwe_boost(conn):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    f = Finding(id="F1", source=SourceTool.ZAP, name="SQL Injection", method="GET", url="http://t/rest/products/search?q=a",
                parameter="q", cwe=89, evidence=[Evidence(id="E1", kind="response_body_excerpt", text="HTTP/1.1 500")])
    hits = kb.retrieve_for_finding(conn, f, 3)
    assert hits and any("CWE-89" in h.why for h in hits)
    assert "evidence" not in kb.query_for(f).lower()


def test_condition_d_excludes_lab_tags_but_search_keeps_them(conn):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    query = "SQL injection in login"
    tags = {r.id: r.source_tag for r in kb.records(conn)}
    assert tags["JS-SQLI"] == "juice-shop" and tags["DVWA-SQLI"] == "dvwa" and tags["CWE-89"] == "general"

    retrieved = kb.retrieve_for_finding(conn, F, 10)
    assert retrieved
    assert all(h.record.source_tag not in kb.DEFAULT_EXCLUDE_TAGS for h in retrieved)
    assert any(h.record.id == "CWE-89" for h in retrieved)

    only_js = kb.retrieve_for_finding(conn, F, 10, exclude_tags={"juice-shop"})
    assert any(h.record.id == "DVWA-SQLI" for h in only_js) and all(h.record.source_tag != "juice-shop" for h in only_js)

    searchable = kb.search(conn, query, 10)
    assert any(h.record.id == "JS-SQLI" for h in searchable)
    assert any(h.record.id == "DVWA-SQLI" for h in searchable)


def test_excluded_tags_never_appear_for_any_query(conn):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    for r in kb.records(conn):  # every record's own title is the strongest possible query for it
        hits = kb.search(conn, r.title + " " + r.summary, 50, category=r.category, exclude_tags=kb.DEFAULT_EXCLUDE_TAGS)
        assert all(h.record.source_tag not in kb.DEFAULT_EXCLUDE_TAGS for h in hits)


def test_source_tag_rules():
    assert kb.validate_record(rec())["source_tag"] == "general"
    assert kb.validate_record(rec(source="DVWA"))["source_tag"] == "dvwa"
    assert kb.validate_record(rec(target_tag="juice-shop", summary="As seen in OWASP Juice Shop."))["source_tag"] == "juice-shop"
    with pytest.raises(kb.KBError, match="names a lab target"):
        kb.validate_record(rec(summary="The Juice Shop login form is injectable."))
    with pytest.raises(kb.KBError, match="names a lab target"):
        kb.validate_record(rec(remediation="Compare with DVWA impossible level."))
    with pytest.raises(kb.KBError, match="source_tag"):
        kb.validate_record(rec(source_tag="Bad Tag!"))
    assert kb.parse_tags("juice-shop, DVWA") == {"juice-shop", "dvwa"}
    assert kb.parse_tags("none") == frozenset() and kb.parse_tags("") == frozenset()
    assert kb.parse_tags(None) == kb.DEFAULT_EXCLUDE_TAGS
    with pytest.raises(kb.KBError):
        kb.parse_tags("ok,not ok")


@pytest.mark.parametrize("payload", ["<script>alert(1)</script>", "' OR '1'='1", "id=1 UNION SELECT password",
                                     "../../../../etc/passwd", "<!ENTITY xxe SYSTEM 'x'>", "%2e%2e%2fboot.ini",
                                     "?id=10 AND 1=2", "javascript:alert(document.cookie)"])
def test_payload_text_is_refused(payload):
    with pytest.raises(kb.KBError, match="payload"):
        kb.validate_record(rec(detection_indicators=f"Send {payload} and watch."))


def test_search_returns_one_chunk_per_document(conn):
    chunks = [rec(id=f"DOC-A#{i}", summary=f"Database query built from untrusted input, part {i}.") for i in range(1, 4)]
    kb.import_records(conn, chunks + [rec(id="DOC-B", summary="Database query built from untrusted input.")])
    kb.build_index(conn, embed.HashingEmbedder())
    hits = kb.search(conn, "database query built from untrusted input", 5)
    assert sorted(h.record.doc_id for h in hits) == ["DOC-A", "DOC-B"]
    assert kb.stats(conn)["documents"] == 2


def test_version_1_database_is_migrated_and_tags_backfilled(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript(kb.SCHEMA)
    old.execute("PRAGMA user_version = 1")
    for rid, source in (("CWE-89", "MITRE CWE"), ("JS-SQLI", "OWASP Juice Shop"), ("DVWA-SQLI", "DVWA")):
        old.execute("INSERT INTO kb_records (id, title, category, source, source_url, license, summary) "
                    "VALUES (?, 't', 'SQL injection', ?, 'https://x.test/', 'l', 's')", (rid, source))
    old.commit()
    # a read-only view of the old file still derives tags (the dashboard does not migrate)
    ro = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    ro.row_factory = sqlite3.Row
    assert {r.id: r.source_tag for r in kb.records(ro)}["JS-SQLI"] == "juice-shop"
    ro.close()
    old.close()

    c = kb.connect(path)
    assert c.execute("PRAGMA user_version").fetchone()[0] == len(kb.MIGRATIONS)
    assert dict(c.execute("SELECT id, source_tag FROM kb_records").fetchall()) == {
        "CWE-89": "general", "JS-SQLI": "juice-shop", "DVWA-SQLI": "dvwa"}
    assert "excluded_tags" in [r[1] for r in c.execute("PRAGMA table_info(rag_analyses)")]
    c.close()


def test_fresh_database_has_tag_columns(conn):
    assert "source_tag" in [r[1] for r in conn.execute("PRAGMA table_info(kb_records)")]
    assert "excluded_tags" in [r[1] for r in conn.execute("PRAGMA table_info(rag_analyses)")]


def test_embedder_roundtrip_and_local_only():
    e = embed.HashingEmbedder()
    e.fit(["alpha beta", "beta gamma"])
    e2 = embed.from_name(e.name, e.state())
    assert e.embed("alpha") == e2.embed("alpha")
    with pytest.raises(Exception):
        embed.LlamaEmbedder("http://example.com:8080")


def _out(verdict, conf=0.9, cited=True):
    ev = ["E1"] if cited else []
    return TriageOutput(verdict=verdict, confidence=conf, explanation="The response shows an error.",
                        cited_evidence=ev, validation_step="Retry in Burp Repeater.", remediation="Use parameterised queries.")


def test_classify_never_confirms_without_manual_label():
    assert rag.classify(_out("genuine"), None, None)[0] == "Likely"
    assert rag.classify(_out("genuine"), None, "false_positive")[0] == "Likely"
    assert rag.classify(_out("genuine"), None, "genuine")[0] == "Likely"   # a label is its own layer; this never confirms
    assert rag.classify(_out("genuine", conf=0.4), None, None)[0] == "Potential"
    assert rag.classify(_out("genuine", cited=False), None, None)[0] == "Potential"
    assert rag.classify(_out("uncertain"), None, None)[0] == "Needs Manual Verification"
    assert rag.classify(None, None, None)[0] == "Needs Manual Verification"
    assert rag.classify(_out("false_positive"), None, None)[0] == "False Positive"
    assert rag.classify(_out("false_positive", cited=False), None, None)[0] == "Needs Manual Verification"
    certain = _out("genuine")
    certain.explanation = "This is definitely a confirmed vulnerability."
    klass, flags = rag.classify(certain, None, None)
    assert klass == "Likely" and any("certainty" in x for x in flags)


class Fake:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def chat(self, model, system, user, **kw):
        self.calls.append((system, user))
        return LLMResult(content=self.replies.pop(0), latency_s=0.1, model=model, prompt_tokens=1, output_tokens=1)


F = Finding(id="F1", source=SourceTool.ZAP, name="SQL Injection", method="GET", url="http://t/rest/products/search?q=a",
            parameter="q", cwe=89, evidence=[Evidence(id="E1", kind="response_body_excerpt", text="HTTP/1.1 500 SQLITE_ERROR")])


def _hits(conn):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    return kb.retrieve_for_finding(conn, F, 2)


def test_prompt_separates_evidence_from_knowledge(conn):
    hits = _hits(conn)
    user = rag.build_user(F, hits)
    assert "E1" in user and "K1" in user and "SQLITE_ERROR" in user
    assert user.index("K1") != user.index("E1")


def test_analyse_one_valid_and_retry(conn):
    hits = _hits(conn)
    good = json.dumps({"verdict": "genuine", "confidence": 0.9, "explanation": "The response contains an error.",
                       "cited_evidence": ["E1"], "validation_step": "Retry.", "remediation": "Parameterise."})
    client = Fake(["not json", good])
    r = rag.analyse_one(client, "m", F, hits)
    assert r["valid"] == 1 and len(client.calls) == 2 and r["classification"] in ("Likely", "Potential")
    bad = Fake(["x", "y"])
    r2 = rag.analyse_one(bad, "m", F, hits)
    assert r2["valid"] == 0 and r2["classification"] == "Needs Manual Verification"


def _register_with(tmp_path, findings):
    from triage import register
    reg = register.connect(tmp_path / "reg.db")
    for f in findings:
        reg.execute("INSERT INTO findings VALUES (?, ?, ?)", (f.id, f.source.value, f.model_dump_json()))
    reg.commit()
    return reg


def test_run_records_what_was_excluded_and_keys_runs_by_it(conn, tmp_path):
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    reg = _register_with(tmp_path, [F])
    good = json.dumps({"verdict": "uncertain", "explanation": "Not enough evidence.", "validation_step": "Check.",
                       "remediation": "Fix.", "condition_present": {"answer": "unknown"}, "resource_sensitivity": "unknown",
                       "missing_evidence": ["the full response"]})  # prompt v2.0 answer
    assert rag.run(reg, conn, Fake([good]), "m") == 1
    assert rag.run(reg, conn, Fake([]), "m") == 0  # same exclusion: already done
    assert rag.run(reg, conn, Fake([good]), "m", exclude_tags=frozenset()) == 1  # different exclusion: a new run
    reg.close()
    rows = conn.execute("SELECT run_id, excluded_tags, retrieved FROM rag_analyses ORDER BY run_id").fetchall()
    assert {r["excluded_tags"] for r in rows} == {"dvwa+juice-shop", "none"}
    guarded = next(r for r in rows if r["excluded_tags"] == "dvwa+juice-shop")
    assert guarded["run_id"].endswith("|ex:dvwa+juice-shop")
    assert all(item["tag"] == "general" for item in json.loads(guarded["retrieved"]))


REGISTER = Path(__file__).resolve().parents[1] / "data" / "register.db"


@pytest.mark.skipif(not REGISTER.is_file(), reason="the frozen study register is not present")
def test_no_lab_record_is_retrieved_for_any_study_finding(conn):
    """Phase 4 test: with the default exclusion, no Juice Shop or DVWA record reaches any of the study findings."""
    from triage import register

    reg = sqlite3.connect(f"file:{REGISTER}?mode=ro", uri=True)  # the frozen register is only read
    reg.row_factory = sqlite3.Row
    try:
        ids = [r[0] for r in reg.execute("SELECT finding_id FROM labels")]
        findings = register.findings(reg, ids=ids)
    finally:
        reg.close()
    assert len(findings) == 50
    kb.import_file(conn, SEED)
    kb.build_index(conn, embed.HashingEmbedder())
    for f in findings:
        hits = kb.retrieve_for_finding(conn, f, 5)
        assert all(h.record.source_tag == "general" for h in hits), (f.id, [h.record.id for h in hits])
