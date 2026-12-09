"""Five-level classification and the executive summary."""

import json

from triage import levels
from triage.schema import Evidence, Finding, SourceTool
from test_web import env, sign_in  # noqa: F401


def out(verdict="genuine", conf=0.9, cited=("E1",), expl="The response shows an error."):
    return json.dumps({"verdict": verdict, "confidence": conf, "explanation": expl, "cited_evidence": list(cited),
                       "validation_step": "Retry in Repeater.", "remediation": "Fix it."})


OK, BAD = json.dumps({"failures": 0}), json.dumps({"failures": 2})


def test_level_of_output():
    assert levels.level_of_output(out(), OK, True)[0] == "Likely"
    assert levels.level_of_output(out(conf=0.4), OK, True)[0] == "Potential"
    assert levels.level_of_output(out(), BAD, True)[0] == "Potential"
    assert levels.level_of_output(out(cited=()), OK, True)[0] == "Potential"
    assert levels.level_of_output(out("uncertain"), OK, True)[0] == "Needs Manual Verification"
    assert levels.level_of_output(out("false_positive"), OK, True)[0] == "False Positive"
    assert levels.level_of_output(out("false_positive", cited=()), OK, True)[0] == "Needs Manual Verification"
    assert levels.level_of_output(None, None, False)[0] == "Needs Manual Verification"
    assert levels.level_of_output("{not json", None, True)[0] == "Needs Manual Verification"


def test_model_alone_can_never_confirm():
    for v in ("genuine", "false_positive", "uncertain"):
        for conf in (0.1, 0.99):
            for chk in (OK, BAD, None):
                assert levels.level_of_output(out(v, conf, expl="This is definitely confirmed."), chk, True)[0] != "Confirmed"


def test_final_level_layers():
    assert levels.final_level("Likely", "genuine") == ("Confirmed", "manual verification")
    assert levels.final_level("Likely", "false_positive") == ("False Positive", "manual verification")
    assert levels.final_level("Potential", "unverifiable") == ("Potential", "AI interpretation")
    assert levels.final_level("Potential", None) == ("Potential", "AI interpretation")
    assert levels.final_level(levels.NOT_ANALYSED, None) == (levels.NOT_ANALYSED, "none")


def test_most_common_and_ties():
    assert levels.most_common_level(["Likely", "Likely", "Potential"]) == "Likely"
    assert levels.most_common_level(["Likely", "Potential"]) == "Needs Manual Verification"
    assert levels.most_common_level([]) == levels.NOT_ANALYSED


def _f(i, risk="High", name="SQL Injection"):
    return Finding(id=i, source=SourceTool.ZAP, name=name, url=f"http://127.0.0.1:3000/{i}", scanner_risk=risk, cwe=89,
                   evidence=[Evidence(id="E1", kind="request_line", text="GET /")])


def test_summary_text_is_code_generated_and_honest():
    rows = levels._rows([_f("a"), _f("b", "Low", "XSS"), _f("c"), _f("d")], {"a": "genuine", "c": "false_positive"},
                        {"a": [("Likely", [], 0.9)], "b": [("Potential", [], 0.5)], "c": [("Likely", [], 0.8)]})
    s = levels.summarise(rows, "condition C")
    assert s["counts"]["Confirmed"] == 1 and s["counts"]["False Positive"] == 1 and s["counts"]["Potential"] == 1
    assert s["not_analysed"] == 1 and s["n"] == 3 and s["manual_n"] == 2
    assert "advisory" in s["text"] and "1 findings were not analysed" in s["text"]
    assert any("manual verification found a false positive" in f for r in rows for f in r.flags)
    assert levels.summarise([], "x")["text"].startswith("0 findings")


def test_page(env):
    app, users, _ = env
    c = app.test_client()
    assert c.get("/triage").status_code == 302
    sign_in(c, users)
    page = c.get("/triage").get_data(as_text=True)
    assert "Executive summary" in page and "Confirmed" in page and "manual verification" in page
    assert "No model wrote it" in page
    assert c.get("/triage?src=B&level=Likely").status_code == 200
    assert c.get("/triage?src=<x>&level=<script>").status_code == 200
    d = c.get("/triage?src=D").get_data(as_text=True)
    assert "No condition D analyses exist yet" in d


def test_condition_d_rows_and_page(env, tmp_path):
    from triage import kb
    app, users, _ = env
    k = kb.connect(tmp_path / "k.db")
    k.execute("INSERT INTO rag_analyses (run_id, finding_id, model, prompt_version, embedder, retrieved, valid, verdict, classification,"
              " output_json, checker_json, flags, latency_s, created_at) VALUES ('r','zap-1','m','rag-1.0','h','[]',1,'genuine','Likely',?,'{}','[]',1.0,'2026')",
              (out(),))
    k.commit()
    k.close()
    app.config["KNOWLEDGE_DB"] = str(tmp_path / "k.db")
    c = app.test_client()
    sign_in(c, users)
    page = c.get("/triage?src=D").get_data(as_text=True)
    assert "No condition D analyses" not in page and "confidence 0.90" in page and "Confirmed" in page
