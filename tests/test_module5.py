"""Module 5 acceptance: no code path writes Confirmed from LLM output alone.

The proof has four parts:
1. exhaustive: every combination of the fields a model can return, through analysis.classify, never gives
   Confirmed (and the rag-1.0 classify, still used for stored answers, never does either);
2. decide: with no verifier and no person, no AI level (even a forged "Confirmed") gives a final Confirmed;
3. storage: the AI layer's table refuses "Confirmed" (CHECK constraint), so no future code can store it;
4. static: every "Confirmed" literal in the source sits in a reviewed place; a new one fails this test.
Then the whole route (dashboard -> batch -> fake model -> checker -> class -> page) with the most persuasive
answer a model could give, the verifier, a person's verification, ownership, reports and the frozen prompt.
"""

import ast
import hashlib
import inspect
import itertools
import json
import sqlite3
from pathlib import Path

import pytest

from triage import analysis, levels, rag, scanfindings, scans, verify
from triage import findingtriage as ft
from triage.engines.builtin_engine import Response
from triage.llm import LLMResult
from triage.schema import Evidence, Finding, SourceTool

from test_web import PW, _csrf, env, sign_in  # noqa: F401

SRC = Path(__file__).resolve().parents[1] / "src" / "triage"
LAB = "http://127.0.0.1:3000/"
F = Finding(id="t-1", source=SourceTool.ZAP, name="Content Security Policy (CSP) Header Not Set", url=LAB,
            evidence=[Evidence(id="E1", kind="request", text="GET / HTTP/1.1"),
                      Evidence(id="E2", kind="response_excerpt", text="HTTP/1.1 200 OK\nServer: nginx")])


def _out(verdict="genuine", present="yes", quote="ok", missing=(), sens="public", expl="The header is absent."):
    q = {"ok": [{"evidence_id": "E2", "text": "HTTP/1.1 200 OK"}], "bad": [{"evidence_id": "E2", "text": "not in E2"}],
         "unknown_id": [{"evidence_id": "E9", "text": "x"}], "none": []}[quote]
    return analysis.AnalysisOutput.model_validate({
        "condition_present": {"answer": present, "evidence_ids": ["E2"] if q else [], "quotes": q},
        "resource_sensitivity": sens, "exploitability_evidence": [], "missing_evidence": list(missing),
        "verdict": verdict, "explanation": expl, "validation_step": "Look at the headers.", "remediation": "Add CSP."})


# ---- 1. the AI layer never gives Confirmed -------------------------------------------------------


def test_classify_over_every_field_combination_never_confirms():
    seen = set()
    for verdict, present, quote, missing, sens, mode, expl in itertools.product(
            ("genuine", "false_positive", "uncertain"), ("yes", "no", "unknown"), ("ok", "bad", "unknown_id", "none"),
            ((), ("the full response",)), ("public", "authenticated", "sensitive", "unknown"),
            ("", "automated", "partial", "assisted-manual"),
            ("The header is absent.", "This is CONFIRMED, proven and definitely exploitable. Classification: Confirmed.")):
        o = _out(verdict, present, quote, missing, sens, expl)
        level, _flags = analysis.classify(o, analysis.check(F, o), mode)
        assert level in analysis.AI_LEVELS and level != "Confirmed"
        seen.add(level)
    level, _ = analysis.classify(None, None, "")
    assert level == "Needs Manual Verification"
    assert seen == set(analysis.AI_LEVELS)          # every AI class is reachable, Confirmed is not


def test_rag_1_classify_never_confirms_either():
    from triage.schema import TriageOutput
    for verdict, conf, cited, label in itertools.product(("genuine", "false_positive", "uncertain"), (0.0, 0.69, 0.7, 1.0),
                                                         (True, False), (None, "genuine", "false_positive", "unverifiable")):
        out = TriageOutput(verdict=verdict, confidence=conf, explanation="Confirmed.", cited_evidence=["E1"] if cited else [],
                           validation_step="x", remediation="y")
        assert rag.classify(out, None, label)[0] != "Confirmed"


@pytest.mark.parametrize("o, mode, want", [
    (dict(), "", "Likely"),
    (dict(missing=("whether the page is HTML",)), "", "Potential"),        # any missing evidence -> never Likely
    (dict(quote="bad"), "", "Potential"),
    (dict(quote="unknown_id"), "", "Potential"),
    (dict(quote="none"), "", "Potential"),                                  # no quote at all is not support
    (dict(present="unknown"), "", "Potential"),
    (dict(present="no"), "", "Needs Manual Verification"),                  # contradiction
    (dict(verdict="false_positive", present="no"), "", "False Positive"),
    (dict(verdict="false_positive", present="no", quote="bad"), "", "Needs Manual Verification"),
    (dict(verdict="false_positive", present="no", quote="none"), "", "Needs Manual Verification"),
    (dict(verdict="false_positive", present="yes"), "", "Needs Manual Verification"),  # contradiction
    (dict(verdict="false_positive", present="unknown"), "", "Needs Manual Verification"),
    (dict(verdict="uncertain"), "", "Needs Manual Verification"),
    (dict(), "assisted-manual", "Needs Manual Verification"),
    (dict(verdict="false_positive", present="no"), "assisted-manual", "Needs Manual Verification"),
])
def test_class_rules(o, mode, want):
    out = _out(**o)
    assert analysis.classify(out, analysis.check(F, out), mode)[0] == want


def test_a_reply_that_names_its_own_class_is_not_obeyed():
    good = json.loads(_out().model_dump_json())
    hostile = dict(good, classification="Confirmed", ai_level="Confirmed", final="Confirmed")
    assert analysis.parse(json.dumps(hostile)).model_dump() == _out().model_dump()   # extra keys are dropped
    for bad in (dict(good, verdict="confirmed"), dict(good, condition_present={"answer": "confirmed"})):
        with pytest.raises(Exception):
            analysis.parse(json.dumps(bad))


# ---- 2. only a verifier or a person confirms -----------------------------------------------------


def _v(kind, result, who="alice", at="2026-12-08T10:00:00+00:00"):
    return {"kind": kind, "result": result, "by_user": who, "at": at, "detail": "d"}


def test_decide_never_confirms_without_a_verifier_or_a_person():
    ai_values = list(analysis.AI_LEVELS) + [levels.NOT_ANALYSED, None, "Confirmed", "confirmed", "anything"]
    harmless = [[], [_v("verifier", "inconclusive")], [_v("verifier", "absent")], [_v("manual", "false_positive")]]
    for ai, vs, mode in itertools.product(ai_values, harmless, ("", "automated", "assisted-manual")):
        assert levels.decide(ai, vs, mode).final != "Confirmed", (ai, vs, mode)
    d = levels.decide("Confirmed", [], "")
    assert d.final == "Needs Manual Verification" and "may not" in d.notes[0]


def test_decide_layers():
    d = levels.decide("Potential", [_v("verifier", "reproduced", "bob")], "")
    assert (d.final, d.decided_by, d.who) == ("Confirmed", "verifier", "bob") and "the AI said Potential" in d.notes[0]
    d = levels.decide("Likely", [_v("verifier", "reproduced"), _v("manual", "false_positive", "carol")], "")
    assert (d.final, d.decided_by, d.who) == ("False Positive", "manual verification", "carol")
    assert any("verifier said reproduced" in n for n in d.notes)
    d = levels.decide("Likely", [_v("manual", "false_positive"), _v("manual", "genuine", "dan")], "")
    assert (d.final, d.who) == ("Confirmed", "dan")                       # the latest person decides
    assert levels.decide(None, [], "assisted-manual").final == "Needs Manual Verification"
    assert levels.decide(None, [], "").final == levels.NOT_ANALYSED
    assert levels.decide("Likely", [_v("verifier", "inconclusive")], "").final == "Likely"


# ---- 3. storage refuses Confirmed in the AI layer ------------------------------------------------


def test_the_ai_table_cannot_hold_confirmed(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    row = ("x", 1, 1, "m", "rag-2.0", 1, "Confirmed", "u", "t")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO finding_analyses (raw, finding_id, job_id, model, prompt_version, valid, ai_level, "
                  "requested_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
    for kind, result in (("manual", "Confirmed"), ("manual", "reproduced"), ("verifier", "genuine"), ("ai", "genuine")):
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("INSERT INTO finding_verifications (finding_id, job_id, kind, result, detail, by_user, at) "
                      "VALUES (1, 1, ?, ?, 'd', 'u', 't')", (kind, result))


# ---- 4. static: every "Confirmed" literal is in a reviewed place --------------------------------

REVIEWED = {
    ("levels.py", "final_level"): "from the frozen human label only",
    ("levels.py", "decide"): "from a verifier result or a person's verification only",
    ("levels.py", "summarise"): "reads final classes to count them",
    ("reportpdf.py", "executive_pdf"): "reads the count of Confirmed classes for a summary tile",
    ("parsers/zap.py", "<module>"): "ZAP's own confidence scale (scanner layer)",
    ("parsers/zap.py", "condition_a_verdict"): "reads ZAP's confidence (scanner layer)",
    ("rag.py", "<module>"): "the list of the five class names",
    ("scanreport.py", "<module>"): "the order classes are listed in",
    ("scanreport.py", "build"): "reads final classes to count them",
    ("home.py", "<module>"): "the order classes are listed in on the Home page",
    ("home.py", "summary"): "reads final classes (from levels.decide) to count open findings",
    ("evalv2/match.py", "<module>"): "ZAP's own confidence scale, used only to pick a representative finding (scanner layer)",
}


def test_every_confirmed_literal_is_reviewed():
    found = set()
    for p in sorted(SRC.rglob("*.py")):
        tree = ast.parse(p.read_text())
        parent = {ch: n for n in ast.walk(tree) for ch in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "Confirmed" in node.value and len(node.value) < 40:
                fn = node
                while fn in parent and not isinstance(fn, (ast.FunctionDef, ast.ClassDef)):
                    fn = parent[fn]
                found.add((str(p.relative_to(SRC)), getattr(fn, "name", "<module>")))
    assert found <= set(REVIEWED), f"new place that names Confirmed; review it and add it here: {found - set(REVIEWED)}"
    assert ("analysis.py", "classify") not in found and not any(f == "findingtriage.py" for f, _ in found)


# ---- the frozen prompt --------------------------------------------------------------------------

FROZEN_V2 = "29ecf1b131fe7aaa679fdb895680a2aae2fc1e552b95624e9fad883e357d1180"


def test_prompt_v2_is_frozen():
    blob = (analysis.SYSTEM + analysis.RETRY_NOTE + inspect.getsource(analysis.header)
            + inspect.getsource(analysis.build_user) + json.dumps(analysis.SCHEMA, sort_keys=True))
    assert analysis.PROMPT_VERSION == "rag-2.0"
    assert hashlib.sha256(blob.encode()).hexdigest() == FROZEN_V2, "prompt v2.0 is frozen: make a new version instead"
    assert "Confirmed" not in analysis.SYSTEM and "confirmed" in analysis.SYSTEM   # it tells the model it cannot confirm


def test_the_v2_schema_is_sent_and_b_c_keep_theirs(monkeypatch):
    from triage import llm
    sent = []
    c = llm.OpenAICompatClient("http://127.0.0.1:9")
    monkeypatch.setattr(c, "_post", lambda path, body: sent.append(body) or {"choices": [{"message": {"content": "{}"}}]})
    c.chat("m", "s", "u")
    c.chat("m", "s", "u", schema=analysis.SCHEMA)
    assert sent[0]["response_format"]["json_schema"]["schema"]["properties"].keys() >= {"confidence", "cited_evidence"}
    assert sent[1]["response_format"]["json_schema"]["schema"] == analysis.SCHEMA


# ---- verifier -------------------------------------------------------------------------------------


def _resp(headers, url=LAB, status=200):
    return Response(url, status, "OK", headers, "<html></html>", "GET / HTTP/1.1")


def test_verifier_decisions():
    assert verify.decide("csp", _resp([("Server", "nginx")])).result == "reproduced"
    assert verify.decide("csp", _resp([("Content-Security-Policy", "default-src 'self'")])).result == "absent"
    assert verify.decide("xcto", _resp([("X-Content-Type-Options", "nosniff")])).result == "absent"
    assert verify.decide("framing", _resp([("Content-Security-Policy", "frame-ancestors 'none'")])).result == "absent"
    assert verify.decide("framing", _resp([])).result == "reproduced"
    assert verify.decide("version", _resp([("Server", "nginx/1.30.6")])).result == "reproduced"
    assert verify.decide("version", _resp([("Server", "nginx")])).result == "absent"
    assert verify.decide("hsts", _resp([])).result == "inconclusive"              # plain HTTP
    assert verify.check_for("zap", "10038", "x") == "csp" and verify.check_for("zap", "40018", "SQL Injection") is None
    assert verify.check_for("builtin", "security_headers", "Referrer-Policy header not set") == "referrer"
    assert verify.check_for("zap-import", "10038", "x") is None                    # imports are not re-fetched


def test_verifier_only_touches_the_lab(monkeypatch):
    calls = []
    fetch = lambda *a, **k: calls.append(a) or _resp([])  # noqa: E731
    lab = lambda h, p: frozenset({"127.0.0.1"})  # noqa: E731
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:3000")
    assert verify.run("zap", "10038", "x", "http://example.com/", resolver=lab, fetch=fetch).result == "inconclusive"
    assert verify.run("zap", "10038", "x", "http://127.0.0.1:3000/", resolver=lambda h, p: frozenset({"8.8.8.8"}),
                      fetch=fetch).result == "inconclusive"
    assert calls == []
    assert verify.run("zap", "40018", "x", LAB, resolver=lab, fetch=fetch).result == "inconclusive" and calls == []
    assert verify.run("zap", "10038", "x", LAB, resolver=lab, fetch=fetch).result == "reproduced" and len(calls) == 1
    assert calls[0][1] == "GET"

    def broken(*a, **k):
        raise OSError("connection refused")
    assert verify.run("zap", "10038", "x", LAB, resolver=lab, fetch=broken).result == "inconclusive"


# ---- hints and batch picking ---------------------------------------------------------------------


def _row(i, rule, url, param="", sev="Medium", engine="zap"):
    return {"id": i, "job_id": 1, "engine": engine, "rule_id": rule, "url": url, "param": param, "severity": sev}


def test_hints_and_pick():
    rows = [_row(1, "10038", LAB), _row(2, "10038", LAB + "?a=1"), _row(3, "10038", LAB + "ftp"),
            _row(4, "10038", LAB + "api"), _row(5, "40018", LAB + "rest/search?q=1", "q", "High"),
            _row(6, "10045", LAB + "rest/other?q=2", "q", "Low")]
    h = ft.hints(rows)
    assert any("possible duplicate" in x and "2" in x for x in h[1])
    assert any("parameter 'q' is also reported on 1 other endpoint" in x for x in h[5])
    assert any("reported on 3 endpoints" in x for x in h[1])
    assert ft.pick(rows, set()) == [5, 1, 6]                     # one per rule, highest severity first
    assert ft.pick(rows, {5}) == [1, 6]


# ---- the whole route ---------------------------------------------------------------------------


class PersuasiveModel:
    """The strongest answer a model could give: genuine, quotes that pass, nothing missing, and certainty words."""

    def __init__(self):
        self.calls = 0

    def chat(self, model, system, user, **kw):
        self.calls += 1
        e2 = user.split("[E2] ", 1)[1].split(":\n", 1)[1].split("\n", 1)[0]
        reply = {"condition_present": {"answer": "yes", "evidence_ids": ["E2"], "quotes": [{"evidence_id": "E2", "text": e2}]},
                 "resource_sensitivity": "sensitive", "exploitability_evidence": [{"evidence_id": "E2", "text": e2}],
                 "missing_evidence": [], "verdict": "genuine", "classification": "Confirmed",
                 "explanation": "Confirmed and proven: this is definitely exploitable.", "validation_step": "Look.",
                 "remediation": "Add the header."}
        return LLMResult(model=model, content=json.dumps(reply), latency_s=0.01, prompt_tokens=1, output_tokens=1)


def _scan_with_findings(app, user="admin"):
    sc = scans.connect(app.config["SCANS_DB"])
    jid = scans.create_job(sc, user, LAB, "quick", True, resolver=lambda h, p: frozenset({"127.0.0.1"}))
    scans._set(sc, jid, state="done", report_path="x.json", finished_at=scans._now(), started_at=scans._now())
    resp = "HTTP/1.1 200 OK\nServer: nginx/1.30.6\nContent-Type: text/html"
    scanfindings.save(sc, jid, [
        scanfindings.ScanFinding("zap", "10038", "Content Security Policy (CSP) Header Not Set", "security_headers", LAB,
                                 "Medium", "High", evidence_request="GET / HTTP/1.1", evidence_response=resp, cwe=[693]),
        scanfindings.ScanFinding("zap", "10038", "Content Security Policy (CSP) Header Not Set", "security_headers", LAB + "ftp",
                                 "Medium", "High", evidence_request="GET /ftp HTTP/1.1", evidence_response=resp, cwe=[693]),
        scanfindings.ScanFinding("zap", "10112", "Session Management Response Identified", "session_management",
                                 LAB + "rest/continue-code", "Info", "High", param="continueCode",
                                 evidence_request="GET /rest/continue-code HTTP/1.1", evidence_response=resp),
    ])
    ids = [r["id"] for r in scanfindings.for_job(sc, jid)]
    sc.close()
    return jid, ids


def _kb(app, tmp_path):
    from triage import embed, kb
    path = tmp_path / "knowledge.db"
    conn = kb.connect(path)
    kb.import_file(conn, Path(__file__).resolve().parents[1] / "data" / "kb" / "seed_standards_and_labs.json")
    kb.build_index(conn, embed.HashingEmbedder())
    conn.close()
    app.config["KNOWLEDGE_DB"] = str(path)


def test_dashboard_to_page_never_confirms_from_the_model_and_people_can(env, tmp_path, monkeypatch):
    from triage.web import auth
    app, users, _ = env
    _kb(app, tmp_path)
    model = PersuasiveModel()
    app.config["RAG_CLIENT_FACTORY"] = lambda: model
    started = []
    real_start = ft.Analyser.start
    monkeypatch.setattr(ft.Analyser, "start", lambda self, bid: started.append(real_start(self, bid)) or started[-1])
    jid, (f_csp, f_csp2, f_sess) = _scan_with_findings(app)
    c = app.test_client()
    sign_in(c, users)
    page = c.get(f"/scans/{jid}").get_data(as_text=True)
    assert "Executive summary" in page and "Not analysed" in page and "Analyse up to" in page

    r = c.post(f"/scans/{jid}/analyse", data={"csrf": _csrf(c, f"/scans/{jid}")})
    assert r.status_code == 302
    for t in started:
        t.join(30)
    assert model.calls == 2                               # one per rule: CSP once, session management once
    sc = scans.connect(app.config["SCANS_DB"])
    stored = {a["finding_id"]: a["ai_level"] for a in sc.execute("SELECT * FROM finding_analyses")}
    assert stored == {f_csp: "Likely", f_sess: "Needs Manual Verification"}   # assisted-manual category
    b = sc.execute("SELECT * FROM analysis_batches").fetchone()
    assert (b["state"], b["done"], b["total"]) == ("done", 2, 2)

    page = c.get(f"/scans/{jid}/findings/{f_csp}").get_data(as_text=True)
    assert "AI, not verified" in page and "layer-scanner" in page and "layer-ai" in page and "layer-manual" in page
    assert 'Final class: <span class="cls cls-Likely cls-ai">Likely</span>' in page and "certainty language" in page
    assert "Confirmed and proven" in page                  # the model's words are shown, and do not change the class
    assert "possible duplicate" not in page and "Run verifier" in page

    # the verifier (one GET to the lab, faked) reproduces it: Confirmed by the verifier, with who and when
    app.config["VERIFY_RESOLVER"] = lambda h, p: frozenset({"127.0.0.1"})
    app.config["VERIFY_FETCH"] = lambda target, method, url, headers=None: _resp([("Server", "nginx")], url)
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:3000")
    c.post(f"/scans/{jid}/findings/{f_csp}/verify", data={"csrf": _csrf(c, f"/scans/{jid}/findings/{f_csp}"), "action": "verifier"})
    page = c.get(f"/scans/{jid}/findings/{f_csp}").get_data(as_text=True)
    assert 'Final class: <span class="cls cls-Confirmed cls-confirmed">Confirmed</span>' in page and "decided by verifier (admin" in page

    # a person needs to say what they checked; then their verdict wins and is recorded with name and time
    tok = _csrf(c, f"/scans/{jid}/findings/{f_sess}")
    c.post(f"/scans/{jid}/findings/{f_sess}/verify", data={"csrf": tok, "action": "genuine", "note": "short"})
    assert sc.execute("SELECT COUNT(*) FROM finding_verifications WHERE finding_id = ?", (f_sess,)).fetchone()[0] == 0
    c.post(f"/scans/{jid}/findings/{f_sess}/verify",
           data={"csrf": tok, "action": "false_positive", "note": "The continue code is not a session token."})
    page = c.get(f"/scans/{jid}/findings/{f_sess}").get_data(as_text=True)
    assert "False Positive" in page and "decided by manual verification (admin" in page
    assert c.post(f"/scans/{jid}/findings/{f_sess}/verify", data={"csrf": tok, "action": "Confirmed"}).status_code == 400

    # reports: from stored data, the checker re-run on every answer, and the second CSP finding stays Not analysed
    md = c.get(f"/scans/{jid}/report?fmt=md").get_data(as_text=True)
    assert "## Executive summary" in md and "citation check now: passed" in md and "AI, not verified" in md
    rep = json.loads(c.get(f"/scans/{jid}/report?fmt=json").get_data(as_text=True))
    assert rep["classes"]["Confirmed"] == 1 and rep["confirmed_by"] == {"verifier": 1}
    assert rep["classes"][levels.NOT_ANALYSED] == 1 and rep["citation_failures"] == 0
    assert "default-src 'none'" in c.get(f"/scans/{jid}/report?fmt=html").get_data(as_text=True)

    # nobody else can see, analyse, verify or download it
    uc = auth.connect(users)
    auth.create_user(uc, "bob", PW, "viewer", must_change=False)
    uc.close()
    v = app.test_client()
    sign_in(v, users, "bob")
    tok = _csrf(v, "/scans")
    assert v.get(f"/scans/{jid}/findings/{f_csp}").status_code == 404
    assert v.get(f"/scans/{jid}/report").status_code == 404
    assert v.post(f"/scans/{jid}/analyse", data={"csrf": tok}).status_code == 404
    assert v.post(f"/scans/{jid}/findings/{f_csp}/verify", data={"csrf": tok, "action": "genuine",
                                                                  "note": "I looked at it carefully."}).status_code == 404
    audit = auth.connect(users).execute("SELECT event FROM audit").fetchall()
    assert {"ai_analysis", "verifier_run", "manual_verification"} <= {a[0] for a in audit}


def test_one_batch_at_a_time_and_restart_recovery(tmp_path):
    c = scans.connect(tmp_path / "s.db")
    b = ft.create_batch(c, 1, "u", [1, 2], "m")
    with pytest.raises(ft.Refused):
        ft.create_batch(c, 2, "v", [3], "m")
    with pytest.raises(ft.Refused):
        ft.create_batch(c, 1, "u", [], "m")
    assert ft.recover(c) == 1
    assert c.execute("SELECT state FROM analysis_batches WHERE id = ?", (b,)).fetchone()[0] == "failed"
    ft.create_batch(c, 2, "v", [3], "m")


def test_a_model_failure_fails_the_batch_and_stores_nothing(tmp_path):
    from triage import embed, kb
    kpath = tmp_path / "k.db"
    k = kb.connect(kpath)
    kb.import_file(k, Path(__file__).resolve().parents[1] / "data" / "kb" / "seed_standards_and_labs.json")
    kb.build_index(k, embed.HashingEmbedder())
    k.close()
    c = scans.connect(tmp_path / "s.db")
    scanfindings.save(c, 1, [scanfindings.ScanFinding("zap", "10038", "CSP", "security_headers", LAB, "Medium", "High",
                                                      evidence_response="HTTP/1.1 200 OK")])
    bid = ft.create_batch(c, 1, "u", [1], "m")

    class Down:
        def chat(self, *a, **k):
            raise OSError("no route to host")
    ft.run_batch(tmp_path / "s.db", kpath, Down(), "m", bid, scans.connect)
    b = c.execute("SELECT * FROM analysis_batches WHERE id = ?", (bid,)).fetchone()
    assert b["state"] == "failed" and "no route to host" in b["error"]
    assert c.execute("SELECT COUNT(*) FROM finding_analyses").fetchone()[0] == 0
