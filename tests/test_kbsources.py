"""Knowledge-source importers: fetch/manifest integrity, cleaning, chunking and the three parsers.

All inputs are small synthetic files built here; nothing is downloaded.
"""

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from triage import embed, kb, kbsources
from triage.kbsources import chunk, cwe, wstg


def words(n, word="alpha"):
    return " ".join(f"{word}{i}" for i in range(n))


# ---- cleaning and chunking -----------------------------------------------------------


def test_clean_removes_code_payloads_lab_lines_and_reference_sections():
    md = "\n".join([
        "# Title", "", "Intro with a [link](https://example.test/x) and `Content-Security-Policy`.",
        "```", "<script>alert(1)</script>", "```",
        "Send ' OR '1'='1 to the form.",
        "This was tried on OWASP Juice Shop.",
        "<!-- hidden note -->",
        "## How to Test", "", "Look at the response headers.",
        "| Header | Value |", "|---|---|", "| X-Frame-Options | DENY |",
        "## References", "", "- [Some tool](https://tool.test)",
    ])
    c = chunk.clean(md)
    text = " ".join(t for _, t in c.sections)
    assert "link" in text and "https://example.test" not in text and "Content-Security-Policy" in text
    assert "script" not in text and "1'='1" not in text and "Juice" not in text and "hidden" not in text
    assert "X-Frame-Options ; DENY" in text and "Some tool" not in text
    assert (c.dropped_code_blocks, c.dropped_payload_lines, c.dropped_lab_lines) == (1, 1, 1)
    assert c.skipped_sections == ["References"]


def test_chunks_stay_within_bounds_and_keep_headings():
    sections = [(f"Part {i}", "\n\n".join(words(90, f"w{i}x") for _ in range(3))) for i in range(4)]
    out = chunk.chunks(sections)
    assert len(out) >= 3
    for heading, text in out:
        assert heading.startswith("Part")
        assert len(text.split()) <= chunk.MAX_WORDS + chunk.MIN_WORDS // 2
        assert len(text) <= chunk.MAX_CHARS
    assert out[0][1].startswith("Part 0.")


def test_one_huge_paragraph_is_split():
    out = chunk.chunks([("H", words(1000))])
    assert len(out) >= 3 and all(len(t.split()) <= chunk.MAX_WORDS + chunk.MIN_WORDS // 2 for _, t in out)


# ---- fetch and manifest -----------------------------------------------------------------


def test_fetch_records_manifest_and_ingest_checks_sha256(tmp_path):
    blob = _wstg_tar()
    calls = []

    def fake(url):
        calls.append(url)
        return blob

    entry = kbsources.fetch("wstg", tmp_path, downloader=fake)
    assert calls == ["https://codeload.github.com/OWASP/wstg/tar.gz/refs/tags/v4.2"]
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    meta = manifest["sources"]["wstg"]
    assert meta["licence"] == "CC BY-SA 4.0" and meta["ref"] == "v4.2" and entry["files"]
    (rel, f), = meta["files"].items()
    assert f["sha256"] == kbsources.sha256(blob)

    records, report = kbsources.parse("wstg", tmp_path)
    assert report.documents == 2 and records

    (tmp_path / rel).write_bytes(blob + b"tampered")
    with pytest.raises(kbsources.SourceError, match="sha256"):
        kbsources.parse("wstg", tmp_path)


def test_fetch_refuses_unknown_sources_bad_refs_and_plain_http(tmp_path):
    with pytest.raises(kbsources.SourceError):
        kbsources.fetch("hackerone", tmp_path, downloader=lambda u: b"")
    with pytest.raises(kbsources.SourceError):
        kbsources.fetch("wstg", tmp_path, ref="../../etc", downloader=lambda u: b"")
    with pytest.raises(kbsources.SourceError, match="40-character"):
        kbsources.fetch("cheatsheets", tmp_path, ref="master", downloader=lambda u: b"")
    with pytest.raises(kbsources.SourceError, match="https"):
        kbsources.download("http://cwe.mitre.org/data/xml/cwec_latest.xml.zip")
    with pytest.raises(kbsources.SourceError, match="not been fetched"):
        kbsources.parse("cwe", tmp_path)


def test_commit_refs_use_the_commit_url():
    sha = "a" * 40
    ref, urls = kbsources.source_urls("wstg", sha)
    assert ref == sha and list(urls.values()) == [f"https://codeload.github.com/OWASP/wstg/tar.gz/{sha}"]
    _, urls = kbsources.source_urls("cheatsheets")
    assert all(u.startswith(f"https://raw.githubusercontent.com/OWASP/CheatSheetSeries/{kbsources.CHEATSHEETS_DEFAULT_REF}/")
               for u in urls.values())


# ---- WSTG ----------------------------------------------------------------------------------


def _wstg_doc(test_id, title, body):
    return f"# {title}\n\n|ID          |\n|------------|\n|{test_id}|\n\n## Summary\n\n{body}\n\n## References\n\n- x\n"


def _wstg_tar(extra=None):
    files = {
        "wstg-4.2/document/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
        "07-Test_HTTP_Strict_Transport_Security.md": _wstg_doc("WSTG-CONF-07", "Test HTTP Strict Transport Security",
                                                                "The HSTS header tells the browser to use HTTPS only. " + words(30)),
        "wstg-4.2/document/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection.md":
            _wstg_doc("WSTG-INPV-05", "Testing for SQL Injection", "Untrusted input reaches a database query. " + words(30)),
        "wstg-4.2/document/4-Web_Application_Security_Testing/README.md": "# Index\n\nNo id table here.\n",
        "wstg-4.2/document/5-Reporting/README.md": "# Reporting\n\nNothing.\n",
    }
    files.update(extra or {})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_wstg_parser_finds_tests_by_id_and_maps_categories():
    entry = {"title": "OWASP WSTG", "licence": "CC BY-SA 4.0", "ref": "v4.2", "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, report = wstg.parse(entry, {"wstg.tar.gz": _wstg_tar()})
    by_doc = {r["id"].split("#")[0]: r for r in records}
    assert set(by_doc) == {"WSTG-CONF-07", "WSTG-INPV-05"}
    assert by_doc["WSTG-CONF-07"]["category"] == "Security headers"
    assert by_doc["WSTG-INPV-05"]["category"] == "SQL injection"
    assert by_doc["WSTG-CONF-07"]["source_url"] == ("https://owasp.org/www-project-web-security-testing-guide/v42/"
                                                   "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                                                   "07-Test_HTTP_Strict_Transport_Security")
    assert all(r["source_tag"] == "general" and "v4.2" in r["attribution"] for r in records)
    for r in records:
        kb.validate_record(r)


def test_wstg_later_layout_uses_commit_url_and_title_category():
    sha = "b" * 40
    extra = {f"wstg-{sha}/document/06-Configuration_and_Deployment_Management/10-Content_Security_Policy.md":
             _wstg_doc("WSTG-CONF-10", "Content Security Policy", "Review the Content-Security-Policy header. " + words(30))}
    entry = {"title": "OWASP WSTG", "licence": "CC BY-SA 4.0", "ref": sha, "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, _ = wstg.parse(entry, {"w.tar.gz": _wstg_tar(extra)})
    csp = [r for r in records if r["id"].startswith("WSTG-CONF-10#")]
    assert csp and csp[0]["category"] == "Security headers"
    assert csp[0]["source_url"].startswith(f"https://github.com/OWASP/wstg/blob/{sha}/document/06-")


def test_wstg_category_rules():
    assert wstg.category_for("WSTG-SESS-05", "Testing for Cross Site Request Forgery") == "CSRF"
    assert wstg.category_for("WSTG-INFO-10", "Map Application Architecture") == "Information disclosure"
    assert wstg.category_for("WSTG-ATHZ-04", "Testing for Insecure Direct Object References") == "IDOR"
    assert wstg.category_for("WSTG-BUSL-01", "Test Business Logic Data Validation") == "Other"


# ---- Cheat sheets ----------------------------------------------------------------------------


def test_cheatsheet_parser_uses_curated_categories_and_page_urls():
    from triage.kbsources import cheatsheets

    ref = kbsources.CHEATSHEETS_DEFAULT_REF
    md = ("# Content Security Policy Cheat Sheet\n\n## Introduction\n\nA policy limits where scripts load from. "
          + words(40) + "\n\n```http\nContent-Security-Policy: default-src 'self'\n```\n\n## References\n\n- x\n")
    blobs = {f"cheatsheets-{ref[:7]}/Content_Security_Policy_Cheat_Sheet.md": md.encode(),
             f"cheatsheets-{ref[:7]}/Not_Curated_Cheat_Sheet.md": b"# Ignored\n\ntext"}
    entry = {"title": "OWASP Cheat Sheet Series", "licence": "CC BY-SA 4.0", "ref": ref,
             "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, report = cheatsheets.parse(entry, blobs)
    assert [r["id"] for r in records] == ["CS-Content-Security-Policy#1"]
    r = records[0]
    assert r["category"] == "Security headers" and r["kind"] == "cheat-sheet"
    assert r["source_url"] == "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"
    assert r["title"] == "OWASP Content Security Policy Cheat Sheet - Introduction"
    assert "default-src" not in r["summary"] and report.dropped_code_blocks == 1
    assert len(report.skipped) == len(cheatsheets.CURATED) - 1  # every other curated sheet is reported missing
    kb.validate_record(r)
    assert {c for _, c in cheatsheets.CURATED} - {"Other"} <= set(__import__("triage.categories").categories.CATEGORIES)


# ---- CWE -------------------------------------------------------------------------------------

CWE_NS = "http://cwe.mitre.org/cwe-8"


def _cwe_xml(extra=""):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog Name="CWE" Version="9.9" xmlns="{CWE_NS}"><Weaknesses>
<Weakness ID="89" Name="SQL Injection" Status="Stable">
  <Description>The product builds a query from untrusted input.</Description>
  <Extended_Description><xhtml:p xmlns:xhtml="http://www.w3.org/1999/xhtml">It can change the query logic.</xhtml:p></Extended_Description>
  <Common_Consequences><Consequence><Scope>Confidentiality</Scope><Impact>Read Application Data</Impact></Consequence></Common_Consequences>
  <Detection_Methods><Detection_Method><Method>Automated Static Analysis</Method><Description>Flow analysis finds it.</Description></Detection_Method></Detection_Methods>
  <Potential_Mitigations><Mitigation><Phase>Implementation</Phase><Description>Use parameterised queries.</Description></Mitigation>
  <Mitigation><Description>Send ' OR '1'='1 to test.</Description></Mitigation></Potential_Mitigations>
  <Demonstrative_Examples><Demonstrative_Example><Example_Code>SECRET_CODE_SAMPLE</Example_Code></Demonstrative_Example></Demonstrative_Examples>
  <Mapping_Notes><Usage>Allowed</Usage><Rationale>Base level.</Rationale></Mapping_Notes>
</Weakness>
<Weakness ID="613" Name="Old" Status="Deprecated"><Description>gone</Description></Weakness>
{extra}
</Weaknesses></Weakness_Catalog>""".encode()


def _zip(data, name="cwec_v9.9.xml"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, data)
    return buf.getvalue()


def test_cwe_parser_keeps_the_useful_fields_only():
    entry = {"title": "MITRE CWE", "licence": "CWE Terms of Use", "ref": "latest", "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, report = cwe.parse(entry, {"c.zip": _zip(_cwe_xml())}, [89, 613, 16])
    assert [r["id"] for r in records] == ["CWE-89#1"]
    r = records[0]
    text = r["summary"]
    assert "untrusted input" in text and "query logic" in text and "parameterised" in text and "Flow analysis" in text
    assert "SECRET_CODE_SAMPLE" not in text and "1'='1" not in text
    assert r["cwe"] == [89] and r["category"] == "SQL injection" and "CWE v9.9" in r["attribution"]
    assert r["source_url"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert any("613" in s and "deprecated" in s for s in report.skipped)
    assert any("CWE-16" in s for s in report.skipped)
    kb.validate_record(r)


@pytest.mark.parametrize("bad", [
    b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Weakness_Catalog/>',
    b'<?xml version="1.0"?><!DOCTYPE x SYSTEM "http://evil.test/x.dtd"><Weakness_Catalog/>',
])
def test_cwe_parser_refuses_doctype_and_entities(bad):
    entry = {"title": "MITRE CWE", "licence": "l", "ref": "latest", "fetched_at": "2026-12-08T00:00:00+00:00"}
    with pytest.raises(kbsources.SourceError, match="DOCTYPE"):
        cwe.parse(entry, {"c.zip": _zip(bad)})


# ---- end to end: ingest, index, retrieve -----------------------------------------------------


def test_ingested_chunks_share_a_document_with_the_seed_and_respect_tags(tmp_path):
    raw = tmp_path / "raw"
    kbsources.fetch("cwe", raw, downloader=lambda url: _zip(_cwe_xml()))
    records, _ = kbsources.parse("cwe", raw)
    conn = kb.connect(tmp_path / "k.db")
    seed = Path(__file__).resolve().parents[1] / "data" / "kb" / "seed_standards_and_labs.json"
    kb.import_file(conn, seed)
    n, problems = kb.import_records(conn, records, "kbsources:cwe", replace_source=True)
    assert n == 1 and not problems
    kb.build_index(conn, embed.HashingEmbedder())
    hits = kb.search(conn, "query built from untrusted input parameterised", 10, cwe=89)
    docs = [h.record.doc_id for h in hits]
    assert docs.count("CWE-89") == 1  # the seed record and the official chunk are one document
    # re-ingesting an empty source is refused and keeps what was there
    n, problems = kb.import_records(conn, [], "kbsources:cwe", replace_source=True)
    assert n == 0 and problems and any(r.id == "CWE-89#1" for r in kb.records(conn))
    conn.close()


RAW = Path(__file__).resolve().parents[1] / "data" / "kb" / "raw"


@pytest.mark.skipif(not (RAW / "manifest.json").is_file(), reason="real knowledge sources have not been fetched")
def test_csp_finding_retrieves_csp_guidance_in_top_3(tmp_path):
    """Module 1 acceptance check against the real fetched sources (runs once `triage kb-fetch` has been used)."""
    from triage.schema import Evidence, Finding, SourceTool

    conn = kb.connect(tmp_path / "k.db")
    for name in kbsources.read_manifest(RAW)["sources"]:
        records, _ = kbsources.parse(name, RAW)
        kb.import_records(conn, records, f"kbsources:{name}", replace_source=True)
    kb.build_index(conn, embed.HashingEmbedder())
    f = Finding(id="csp", source=SourceTool.ZAP, name="Content Security Policy (CSP) Header Not Set", method="GET",
                url="http://127.0.0.1:3000/", cwe=693,
                description="Content Security Policy (CSP) is an added layer of security that helps to detect and "
                            "mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks.",
                evidence=[Evidence(id="E1", kind="response_headers", text="HTTP/1.1 200 OK")])
    top = [h.record.doc_id for h in kb.retrieve_for_finding(conn, f, 3)]
    assert "CS-Content-Security-Policy" in top
    conn.close()


# ---- CAPEC, Top 10:2025, NVD ------------------------------------------------------------------

CAPEC_NS = "http://capec.mitre.org/capec-3"


def _capec_xml():
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog Name="CAPEC" Version="9.9" xmlns="{CAPEC_NS}"><Attack_Patterns>
<Attack_Pattern ID="66" Name="SQL Injection" Status="Draft">
  <Description>The attacker changes a query through user input.</Description>
  <Execution_Flow><Attack_Step><Description>STEP_BY_STEP_SECRET</Description></Attack_Step></Execution_Flow>
  <Prerequisites><Prerequisite>Queries are built from user input.</Prerequisite></Prerequisites>
  <Indicators><Indicator>Many malformed queries reach the database.</Indicator></Indicators>
  <Mitigations><Mitigation>Use parameterised queries.</Mitigation></Mitigations>
  <Example_Instances><Example>EXAMPLE_SECRET</Example></Example_Instances>
  <Related_Weaknesses><Related_Weakness CWE_ID="89"/><Related_Weakness CWE_ID="20"/></Related_Weaknesses>
</Attack_Pattern>
<Attack_Pattern ID="1" Name="Unrelated" Status="Draft"><Description>x</Description>
  <Related_Weaknesses><Related_Weakness CWE_ID="1"/></Related_Weaknesses></Attack_Pattern>
<Attack_Pattern ID="2" Name="Old" Status="Deprecated"><Description>x</Description>
  <Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern>
<Attack_Pattern ID="480" Name="Escaping Virtualization" Status="Draft"><Description>x</Description>
  <Related_Weaknesses><Related_Weakness CWE_ID="693"/></Related_Weaknesses></Attack_Pattern>
</Attack_Patterns></Attack_Pattern_Catalog>""".encode()


def test_capec_keeps_linked_patterns_without_attack_steps():
    from triage.kbsources import capec

    entry = {"title": "MITRE CAPEC", "licence": "CAPEC Terms of Use", "ref": "latest", "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, report = capec.parse(entry, {"capec.xml": _capec_xml()})
    assert [r["id"] for r in records] == ["CAPEC-66#1"]
    r = records[0]
    assert "Many malformed queries" in r["summary"] and "parameterised" in r["summary"]
    assert "STEP_BY_STEP_SECRET" not in r["summary"] and "EXAMPLE_SECRET" not in r["summary"]
    assert r["cwe"] == [89] and r["category"] == "SQL injection" and "CAPEC v9.9" in r["attribution"]
    kb.validate_record(r)


def test_top10_2025_maps_cwes_and_skips_tables():
    from triage.kbsources import top10

    md = ("# A02:2025 Security Misconfiguration ![icon](../assets/x.png){: style=\"height:80px\"}\n\n"
          "## Background.\n\n" + "Misconfiguration is common. " + words(30) + "\n\n## Score table.\n\n| CWEs | 16 |\n|---|---|\n| SCORE_ROW | 1 |\n\n"
          "## List of Mapped CWEs\n\n* [CWE-16 Configuration](https://cwe.mitre.org/data/definitions/16.html)\n"
          "* [CWE-942 Permissive Cross-domain Policy](x)\n* [CWE-693 Pillar](x)\n* [CWE-9999 Not ours](x)\n")
    ref = kbsources.TOP10_DEFAULT_REF
    entry = {"title": "OWASP Top 10:2025", "licence": "CC BY-SA 4.0", "ref": ref, "fetched_at": "2026-12-08T00:00:00+00:00"}
    records, report = top10.parse(entry, {f"top10-{ref[:7]}/A02_2025-Security_Misconfiguration.md": md.encode()})
    assert [r["id"] for r in records] == ["T10-2025-A02#1"]
    r = records[0]
    assert r["cwe"] == [16, 942] and r["owasp"] == ["A02:2025"] and r["category"] == "Security misconfiguration"
    assert r["title"] == "OWASP Top 10 A02:2025 Security Misconfiguration - Background"
    assert "SCORE_ROW" not in r["summary"] and "Not ours" not in r["summary"] and "style" not in r["summary"]
    assert r["source_url"] == "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"
    assert len(report.skipped) == len(top10.RISKS) - 1
    kb.validate_record(r)


def test_nvd_records_are_tagged_with_their_lab_and_empty_is_fine():
    from triage.kbsources import nvd

    entry = {"title": "NVD", "licence": "Public domain", "ref": "lab-cpes", "fetched_at": "2026-12-08T00:00:00+00:00"}
    cve = {"cve": {"id": "CVE-2099-0001", "descriptions": [{"lang": "en", "value": "A crafted header causes a crash in nginx."}],
                   "weaknesses": [{"description": [{"value": "CWE-200"}]}]}}
    bad = {"cve": {"id": "CVE-2099-0002", "descriptions": [{"lang": "en", "value": "Send <script>alert(1)</script> to x."}]}}
    blobs = {"nvd/nginx-1.30.6.json": json.dumps({"totalResults": 2, "vulnerabilities": [cve, bad]}).encode(),
             "nvd/juice-shop-20.3.0.json": json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()}
    records, report = nvd.parse(entry, blobs)
    assert [r["id"] for r in records] == ["CVE-2099-0001"]
    assert records[0]["source_tag"] == "juice-shop" and records[0]["cwe"] == [200]
    assert "not endorsed" in records[0]["attribution"]
    assert any("0 CVE" in s for s in report.skipped) and any("CVE-2099-0002" in s for s in report.skipped)
    kb.validate_record(records[0])
    _, urls = kbsources.source_urls("nvd")
    assert all(u.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?") for u in urls.values())


def test_cli_ingest_of_an_empty_source_keeps_existing_records(tmp_path, capsys):
    from triage import cli

    raw = tmp_path / "raw"
    empty = json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()
    kbsources.fetch("nvd", raw, downloader=lambda url: empty)
    db = tmp_path / "k.db"
    assert cli.main(["--kb", str(db), "kb-ingest", "nvd", "--raw", str(raw)]) == 0
    assert "nothing to import" in capsys.readouterr().out


# ---- freeze -------------------------------------------------------------------------------------


def test_freeze_blocks_imports_until_reopened_with_a_reason(tmp_path):
    conn = kb.connect(tmp_path / "k.db")
    with pytest.raises(kb.KBError, match="empty"):
        kb.freeze(conn)
    rec = {"id": "X-1", "title": "SQL injection", "category": "SQL injection", "source": "MITRE CWE",
           "source_url": "https://cwe.mitre.org/data/definitions/89.html", "license": "l", "summary": "Query from input."}
    kb.import_records(conn, [rec])
    frozen = kb.freeze(conn, "C vs D experiment")
    assert frozen["snapshot"] == kb.content_revision(conn) and kb.stats(conn)["frozen"]["note"] == "C vs D experiment"
    with pytest.raises(kb.KBError, match="frozen"):
        kb.import_records(conn, [dict(rec, id="X-2")])
    with pytest.raises(kb.KBError, match="already"):
        kb.freeze(conn)
    with pytest.raises(kb.KBError, match="why"):
        kb.unfreeze(conn, "  ")
    kb.unfreeze(conn, "a source licence was wrong")
    assert kb.frozen(conn) is None
    log = json.loads(conn.execute("SELECT value FROM kb_meta WHERE key = 'freeze_log'").fetchone()[0])
    assert [e["event"] for e in log] == ["freeze", "unfreeze"] and log[1]["reason"] == "a source licence was wrong"
    assert kb.import_records(conn, [dict(rec, id="X-2")])[0] == 1
    conn.close()
