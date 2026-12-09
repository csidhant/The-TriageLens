"""Module 6: detection accuracy against frozen ground truth.

Ground truth (build, load, freeze, refuse changes), the pre-registered matching rules, metrics with zero
denominators, the "framework with AI" filter, and the detection run end to end with a fake ZAP, a fake lab
and a fake model.
"""

import dataclasses
import json
import socket
import sqlite3
import threading
from pathlib import Path

import pytest

from triage import analysis
from triage.engines.base import Target
from triage.engines.builtin_engine import Response, pinned_fetch
from triage.evalv2 import detect, groundtruth as gt, match, metrics, prereg, store
from triage.llm import LLMResult

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://127.0.0.1:8443/"
PIN = lambda h, p: frozenset({"127.0.0.1"})  # noqa: E731

EXPECTED = """# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1
BenchmarkTest00001,sqli,true,89
BenchmarkTest00002,sqli,false,89
BenchmarkTest00003,securecookie,true,614
BenchmarkTest00004,securecookie,false,614
BenchmarkTest00005,xss,true,79
BenchmarkTest00006,xss,false,79
"""
CRAWLER = """<?xml version="1.0" encoding="UTF-8"?>
<benchmarkSuite testsuite="benchmark" version="1.2">
 <benchmarkTest URL="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00001" tcName="BenchmarkTest00001" tcType="SERVLET">
  <header name="BenchmarkTest00001" value="bar" /></benchmarkTest>
 <benchmarkTest URL="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00002" tcName="BenchmarkTest00002" tcType="SERVLET">
  <getparam name="password" value="" /><getparam name="BenchmarkTest00002" value="bar" /></benchmarkTest>
 <benchmarkTest URL="https://localhost:8443/benchmark/securecookie-00/BenchmarkTest00003" tcName="BenchmarkTest00003" tcType="SERVLET">
  <formparam name="BenchmarkTest00003" value="x" /></benchmarkTest>
 <benchmarkTest URL="https://localhost:8443/benchmark/securecookie-00/BenchmarkTest00004" tcName="BenchmarkTest00004" tcType="SERVLET">
  <cookie name="BenchmarkTest00004" value="a b" /></benchmarkTest>
 <benchmarkTest URL="https://localhost:8443/benchmark/xss-00/BenchmarkTest00005" tcName="BenchmarkTest00005" tcType="SERVLET">
  <header name="Referer" value="SafeText" /></benchmarkTest>
 <benchmarkTest URL="https://localhost:8443/benchmark/xss-00/BenchmarkTest00006" tcName="BenchmarkTest00006" tcType="SERVLET">
  <header name="someSecret" value="BenchmarkTest00006" /></benchmarkTest>
</benchmarkSuite>
"""


@pytest.fixture(autouse=True)
def lab(monkeypatch):
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "127.0.0.1:8443")


@pytest.fixture
def files(tmp_path):
    e, c = tmp_path / "expected.csv", tmp_path / "crawler.xml"
    e.write_text(EXPECTED)
    c.write_text(CRAWLER)
    cases = gt.benchmark_cases(e, c)
    out = tmp_path / "gt.csv"
    out.write_text(gt.to_csv(cases, ["test set"]))
    return tmp_path, cases, out


def _frozen(tmp_path, out):
    conn = store.connect(tmp_path / "eval.db")
    gt.freeze(conn, "t", out, target="t", version="1", source="test")
    return conn


# ---- ground truth ------------------------------------------------------------------------------------


def test_benchmark_cases_take_labels_from_owasp_and_requests_from_the_crawler(files):
    _, cases, _ = files
    by = {c.item_key: c for c in cases}
    assert by["BenchmarkTest00001"].is_vulnerable and not by["BenchmarkTest00002"].is_vulnerable
    assert by["BenchmarkTest00001"].url == "/benchmark/sqli-00/BenchmarkTest00001"
    # the input named after the test is the one under test; GET only when there are query inputs (crawler rule)
    assert (by["BenchmarkTest00002"].parameter, by["BenchmarkTest00002"].method) == ("BenchmarkTest00002", "GET")
    assert (by["BenchmarkTest00001"].location, by["BenchmarkTest00001"].method) == ("header", "POST")
    # a header-name test: the input whose value is the test name; otherwise the only input
    assert by["BenchmarkTest00006"].parameter == "someSecret"
    assert by["BenchmarkTest00005"].parameter == "Referer"


def test_stratified_subset_is_balanced_and_repeatable(files):
    _, cases, _ = files
    a = gt.stratified_subset(cases, ("sqli", "xss"), 1, 7)
    assert [c.item_key for c in a] == [c.item_key for c in gt.stratified_subset(cases, ("sqli", "xss"), 1, 7)]
    assert sorted((c.category, c.is_vulnerable) for c in a) == [("sqli", False), ("sqli", True), ("xss", False), ("xss", True)]
    with pytest.raises(gt.GroundTruthError):
        gt.stratified_subset(cases, ("sqli",), 2, 7)


def test_csv_round_trip_and_bad_files_are_refused(files, tmp_path):
    _, cases, out = files
    items, sha = gt.load_csv(out)
    assert [i.item_key for i in items] == [c.item_key for c in cases] and len(sha) == 64
    assert items[3].inputs == (("cookie", "BenchmarkTest00004", "a b"),)
    good = out.read_text().splitlines()
    for bad in ([*good[:2], good[2].replace(",true", ",maybe")],                    # label not true/false
                [*good[:2], good[2].replace("/benchmark", "benchmark", 1)],          # not a path
                [*good[:3], good[2]],                                                # duplicate item
                [good[0], "a,b,c"]):                                                 # wrong header
        p = tmp_path / "bad.csv"
        p.write_text("\n".join(bad) + "\n")
        with pytest.raises(gt.GroundTruthError):
            gt.load_csv(p)


def test_freeze_is_once_and_the_tables_refuse_changes(files):
    tmp_path, _, out = files
    conn = _frozen(tmp_path, out)
    sid = gt.freeze(conn, "t", out, target="t", version="1", source="test")            # same file: no-op
    assert conn.execute("SELECT COUNT(*) FROM gt_sets").fetchone()[0] == 1
    changed = tmp_path / "changed.csv"
    changed.write_text(out.read_text().replace("sqli,89", "sqli,90", 1))
    with pytest.raises(gt.GroundTruthError, match="already frozen"):
        gt.freeze(conn, "t", changed, target="t", version="1", source="test")
    for sql in ("UPDATE gt_items SET is_vulnerable = 1 - is_vulnerable", "DELETE FROM gt_items",
                "UPDATE gt_sets SET sha256 = 'x'", "DELETE FROM gt_sets"):
        with pytest.raises(sqlite3.IntegrityError, match="frozen"):
            conn.execute(sql)
    assert gt.check_frozen(conn, "t", out, gt.sha256_file(out))["id"] == sid
    with pytest.raises(gt.GroundTruthError, match="hash mismatch"):
        gt.check_frozen(conn, "t", changed, gt.sha256_file(out))
    with pytest.raises(gt.GroundTruthError, match="hash mismatch"):
        gt.check_frozen(conn, "t", out, "0" * 64)


def test_the_real_ground_truth_file_is_the_preregistered_one():
    spec = prereg.get("benchmark-1.2-s200-v1")
    path = ROOT / spec.gt_csv
    assert gt.sha256_file(path) == spec.gt_sha256 == "fc7540a04c14e0976062aa627172cf4f06a0440d05ee9091024c546327b5de53"
    items, _ = gt.load_csv(path)
    assert len(items) == 200
    for cat in spec.categories:
        assert sum(1 for i in items if i.category == cat and i.is_vulnerable) == 20
        assert sum(1 for i in items if i.category == cat and not i.is_vulnerable) == 20
    # every label equals OWASP's own expected result
    exp = {r.split(",")[0]: r.split(",")[2] == "true"
           for r in (ROOT / "data/groundtruth/owasp-benchmark-1.2/expectedresults-1.2.csv").read_text().splitlines()
           if r and not r.startswith("#")}
    assert all(exp[i.item_key] is i.is_vulnerable for i in items)
    with pytest.raises(KeyError):
        prereg.get("anything-else")


# ---- matching rules --------------------------------------------------------------------------------


def f(fid, category, url, param="", rule="40018", cwe=(), name="x", engine="zap", severity="High", confidence="Medium"):
    return {"id": fid, "category": category, "url": url, "param": param, "rule_id": rule, "cwe": json.dumps(list(cwe)),
            "name": name, "engine": engine, "severity": severity, "confidence": confidence}


def items_rows(cases):
    return [{"id": n, "category": c.category, "url": c.url, "parameter": c.parameter, "is_vulnerable": int(c.is_vulnerable)}
            for n, c in enumerate(cases, 1)]


def test_categories_map_by_rule_then_cwe_and_only_the_secure_flag_counts_for_cookies():
    assert match.gt_category(f(1, "sqli", "u")) == "sqli"
    assert match.gt_category(f(1, "command_injection", "u")) == "cmdi"
    assert match.gt_category(f(1, "other", "u", rule="10048", cwe=[78], name="Remote Code Execution - Shell Shock")) == "cmdi"
    assert match.gt_category(f(1, "cookies", "u", rule="10011")) == "securecookie"
    assert match.gt_category(f(1, "cookies", "u", rule="cookie_flags", cwe=[614], engine="builtin")) == "securecookie"
    assert match.gt_category(f(1, "cookies", "u", rule="10010", cwe=[1004])) is None          # HttpOnly: not this category
    assert match.gt_category(f(1, "security_headers", "u", rule="10038")) is None


def test_outcomes_follow_the_preregistered_rules(files):
    _, cases, _ = files
    items = items_rows(cases)   # 1 sqli vuln, 2 sqli safe, 3 cookie vuln, 4 cookie safe, 5 xss vuln, 6 xss safe
    p = "https://127.0.0.1:8443/benchmark/"
    finds = [
        f(10, "sqli", p + "sqli-00/BenchmarkTest00001", "benchmarktest00001"),             # TP (case ignored)
        f(11, "sqli", p + "sqli-00/BenchmarkTest00001", "BenchmarkTest00001", rule="40019"),  # same item again: still one TP
        f(12, "sqli", p + "sqli-00/BenchmarkTest00002?password=&BenchmarkTest00002=bar", "password"),  # wrong param: unmatched FP
        f(13, "cookies", p + "securecookie-00/BenchmarkTest00004", "SomeCookie", rule="10011"),  # safe item matched: FP
        f(14, "xss", p + "sqli-00/BenchmarkTest00001", "BenchmarkTest00001"),              # cross-category: unmatched FP
        f(15, "xss", p + "sqli-00/BenchmarkTest00001", "BenchmarkTest00001", rule="40014"),  # same key: counted once
        f(16, "xss", p + "xss-00/BenchmarkTest00005", ""),                                  # no parameter: no match
        f(17, "security_headers", p + "xss-00/BenchmarkTest00005", rule="10038"),           # unscored
    ]
    sc = match.score(items, finds, set(gt.BENCHMARK_CATEGORIES))
    by_item = {o.gt_item_id: o.outcome for o in sc.outcomes if o.gt_item_id}
    assert by_item == {1: "TP", 2: "TN", 3: "FN", 4: "FP", 5: "FN", 6: "TN"}
    assert [o.matched_finding_id for o in sc.outcomes if o.gt_item_id == 1] == [10]
    unmatched = [o for o in sc.outcomes if o.gt_item_id is None]
    assert sc.unmatched_fp == 3 and {o.matched_finding_id for o in unmatched} == {12, 14, 16}
    assert all(o.outcome == "FP" for o in unmatched)
    assert sc.unscored == {"security_headers": 1}


def test_the_ai_filter_drops_only_false_positive(files):
    p = "https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest0000"
    finds = [f(1, "sqli", p + "1", "a"), f(2, "sqli", p + "1", "A", rule="40019"), f(3, "sqli", p + "2", "b"),
             f(4, "security_headers", p + "2")]
    for level in ("Likely", "Potential", "Needs Manual Verification", "Confirmed"):
        kept, removed = match.ai_filter(finds, {"sqli|/benchmark/sqli-00/BenchmarkTest00001|a": level})
        assert (len(kept), removed) == (4, 0)
    kept, removed = match.ai_filter(finds, {"sqli|/benchmark/sqli-00/BenchmarkTest00001|a": "False Positive"})
    assert [x["id"] for x in kept] == [3, 4] and removed == 2       # both findings with that key, nothing else


def test_one_representative_per_key_highest_severity_first():
    p = "https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00001"
    reps = match.representatives([f(1, "sqli", p, "a", severity="Medium"), f(2, "sqli", p, "a", severity="High", confidence="Low"),
                                  f(3, "sqli", p, "a", severity="High", confidence="High"), f(4, "security_headers", p)])
    assert list(reps) == ["sqli|/benchmark/sqli-00/BenchmarkTest00001|a"] and reps[list(reps)[0]]["id"] == 3


# ---- metrics ------------------------------------------------------------------------------------------


def test_metrics_formulas():
    r = metrics.compute(tp=8, fp=2, tn=6, fn=4)
    assert r.values["accuracy"] == pytest.approx(14 / 20)
    assert r.values["precision"] == pytest.approx(0.8) and r.values["recall"] == pytest.approx(8 / 12)
    assert r.values["f1"] == pytest.approx(2 * 0.8 * (8 / 12) / (0.8 + 8 / 12))
    assert r.values["fpr"] == pytest.approx(2 / 8) and r.values["fnr"] == pytest.approx(4 / 12)
    assert metrics.fmt(r, "precision") == "80.0%"


def test_zero_denominators_are_na_with_a_reason_never_0_or_100():
    r = metrics.compute(tp=0, fp=0, tn=5, fn=0)          # reported nothing, no vulnerable items
    for name in ("precision", "recall", "fnr", "f1"):
        assert r.values[name] is None and r.reasons[name] and metrics.fmt(r, name) == "n/a"
    assert r.values["accuracy"] == 1.0 and r.values["fpr"] == 0.0
    r = metrics.compute(tp=0, fp=3, tn=0, fn=2)          # precision and recall both 0
    assert r.values["f1"] is None and "both 0" in r.reasons["f1"]
    r = metrics.compute(0, 0, 0, 0)
    assert all(v is None for v in r.values.values())


def test_paired_comparison_uses_items_only():
    x = [{"gt_item_id": 1, "outcome": "FP"}, {"gt_item_id": 2, "outcome": "TP"}, {"gt_item_id": None, "outcome": "FP"}]
    y = [{"gt_item_id": 1, "outcome": "TN"}, {"gt_item_id": 2, "outcome": "TP"}]
    res = metrics.paired_items(x, y)
    assert res["items"] == 2 and res["c_y_only"] == 1 and res["b_x_only"] == 0


# ---- the run ----------------------------------------------------------------------------------------------


def test_seed_requests_follow_the_crawler_and_refuse_header_injection(files):
    _, cases, _ = files
    rows = {c.item_key: {"item_key": c.item_key, "url": c.url, "inputs": json.dumps([list(x) for x in c.inputs])} for c in cases}
    get = detect.raw_request(rows["BenchmarkTest00002"], ORIGIN)
    assert get.startswith("GET https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00002?password=&BenchmarkTest00002=bar HTTP/1.1\r\n")
    post = detect.raw_request(rows["BenchmarkTest00004"], ORIGIN)
    assert post.startswith("POST ") and "Cookie: BenchmarkTest00004=a%20b\r\n" in post and post.endswith("Content-Length: 0\r\n\r\n")
    hdr = detect.raw_request(rows["BenchmarkTest00001"], ORIGIN)
    assert "\r\nBenchmarkTest00001: bar\r\n" in hdr
    bad = dict(rows["BenchmarkTest00001"], inputs=json.dumps([["header", "X", "a\r\nInjected: 1"]]))
    with pytest.raises(detect.RunRefused):
        detect.raw_request(bad, ORIGIN)
    assert detect.seed_url(rows["BenchmarkTest00002"], ORIGIN).endswith("?password=&BenchmarkTest00002=bar")


class FakeZap:
    def __init__(self, alerts, fail_on=None):
        self._alerts, self.fail_on, self.sent, self.options = alerts, fail_on, [], (35, False)
        self.calls = []

    def version(self): return "2.17.0"
    def new_session(self): self.calls.append("session")
    def limit_load(self, n, d=0): self.calls.append(("threads", n))
    def injection_options(self): return self.options
    def set_injection_options(self, inj, hdr): self.options = (inj, hdr); self.calls.append(("inject", inj, hdr))
    def new_context(self, name, origin, excludes=()): return "1"

    def send_request(self, raw):
        self.sent.append(raw)
        if self.fail_on == "send":
            raise RuntimeError("ZAP went away")

    def passive_remaining(self): return 0
    def start_active(self, url, policy=None, context_id=None): self.calls.append(("active", url, policy)); return "1"
    def active_status(self, sid): return 100
    def stop_active(self, sid): pass
    def alerts(self, base, start=0, count=500): return self._alerts[start:start + count]
    def message(self, mid):
        return {"requestHeader": "POST /benchmark/x HTTP/1.1", "requestBody": "",
                "responseHeader": "HTTP/1.1 200 OK", "responseBody": "Results: query returned rows"}


class Model:
    """Calls the cookie finding a false positive with a passing quote; everything else genuine."""

    def __init__(self):
        self.calls = 0

    def model_digest(self, model): return "sha256:test"

    def chat(self, model, system, user, **kw):
        self.calls += 1
        e1 = user.split("[E1] ", 1)[1].split(":\n", 1)[1].split("\n", 1)[0]
        fp = "Cookie" in user.split("\n", 3)[1] or "SomeCookie" in user
        reply = {"condition_present": {"answer": "no" if fp else "yes", "evidence_ids": ["E1"],
                                       "quotes": [{"evidence_id": "E1", "text": e1}]},
                 "resource_sensitivity": "public", "exploitability_evidence": [], "missing_evidence": [],
                 "verdict": "false_positive" if fp else "genuine", "explanation": "x", "validation_step": "y",
                 "remediation": "z"}
        return LLMResult(model=model, content=json.dumps(reply), latency_s=0.01, prompt_tokens=1, output_tokens=1)


def _kb(tmp_path):
    from triage import embed, kb
    path = tmp_path / "k.db"
    k = kb.connect(path)
    kb.import_file(k, ROOT / "data" / "kb" / "seed_standards_and_labs.json")
    kb.build_index(k, embed.HashingEmbedder())
    k.close()
    return path


def _spec(out):
    return dataclasses.replace(prereg.BENCHMARK_S200, id="test", gt_set="t", gt_csv=str(out), gt_sha256=gt.sha256_file(out),
                               categories=("sqli", "xss", "securecookie"))


def _fetch(target, method, url, headers=None, verify=False):
    return Response(url, 200, "OK", [("Content-Type", "text/html")], "<html>ok</html>", f"{method} {url} HTTP/1.1")


ALERTS = [
    {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Medium", "messageId": "1",
     "url": "https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00001", "param": "BenchmarkTest00001", "cweid": "89"},
    {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Low", "messageId": "2",
     "url": "https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00002?password=&BenchmarkTest00002=bar",
     "param": "BenchmarkTest00002", "cweid": "89"},
    {"pluginId": "10011", "alert": "Cookie Without Secure Flag", "risk": "Low", "confidence": "Medium", "messageId": "3",
     "url": "https://127.0.0.1:8443/benchmark/securecookie-00/BenchmarkTest00004", "param": "SomeCookie", "cweid": "614",
     "evidence": "Set-Cookie: SomeCookie"},
    {"pluginId": "10038", "alert": "CSP Header Not Set", "risk": "Medium", "confidence": "High",
     "url": "https://127.0.0.1:8443/benchmark/xss-00/BenchmarkTest00005", "param": "", "cweid": "693"},
    {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Low",
     "url": "https://evil.example/benchmark/sqli-00/BenchmarkTest00001", "param": "BenchmarkTest00001", "cweid": "89"},
]


def test_a_run_scores_three_systems_and_stores_raw_outcomes_only(files):
    tmp_path, _, out = files
    conn = _frozen(tmp_path, out)
    spec, zap, model = _spec(out), FakeZap(ALERTS), Model()
    gid = detect.start_group(conn, spec, "admin")
    detect.run_group(conn, gid, spec, zap, model, _kb(tmp_path), resolver=PIN, fetch=_fetch,
                     tls=lambda t: {"version": "TLSv1.3", "verified": True, "error": ""}, sleep=lambda s: None)
    g = conn.execute("SELECT * FROM eval_groups WHERE id = ?", (gid,)).fetchone()
    assert g["state"] == "done", g["error"]
    assert (g["model_digest"], g["prompt_version"], g["gt_sha256"]) == ("sha256:test", analysis.PROMPT_VERSION, gt.sha256_file(out))
    assert len(zap.sent) == 6 and zap.options == (35, False)                          # every item seeded; ZAP put back
    assert ("inject", 47, True) in zap.calls
    assert not conn.execute("SELECT 1 FROM eval_findings WHERE url LIKE '%evil.example%'").fetchone()   # out of scope
    res = detect.results_for(conn, gid)
    assert set(res) == {"zap", "framework", "framework_ai"}                           # burp is not run, not faked
    zap_out = {o["gt_item_id"]: o["outcome"] for o in res["zap"]["outcomes"] if o["gt_item_id"]}
    assert zap_out == {1: "TP", 2: "FP", 3: "FN", 4: "FP", 5: "FN", 6: "TN"}
    # the AI judged three locations; it called the cookie one a false positive, so framework_ai drops it
    levels = dict(conn.execute("SELECT match_key, ai_level FROM eval_analyses").fetchall())
    assert len(levels) == 3 and "Confirmed" not in levels.values()
    ai_out = {o["gt_item_id"]: o["outcome"] for o in res["framework_ai"]["outcomes"] if o["gt_item_id"]}
    assert levels["securecookie|/benchmark/securecookie-00/BenchmarkTest00004|"] == "False Positive"
    assert ai_out == {**zap_out, 4: "TN"} and res["framework_ai"]["summary"]["removed_by_ai"] == 1
    assert res["framework_ai"]["summary"]["analysed"] == 3
    with pytest.raises(sqlite3.IntegrityError, match="frozen"):
        conn.execute("UPDATE eval_results SET outcome = 'TP'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO eval_analyses (group_id, finding_id, match_key, model, prompt_version, valid, ai_level, created_at)"
                     " VALUES (1, 1, 'k', 'm', 'p', 1, 'Confirmed', 'now')")
    m = metrics.from_outcomes(res["zap"]["outcomes"])
    assert (m.tp, m.fp, m.tn, m.fn) == (1, 2, 1, 2)


def test_a_failure_is_recorded_and_zap_options_are_restored(files):
    tmp_path, _, out = files
    conn = _frozen(tmp_path, out)
    spec, zap = _spec(out), FakeZap(ALERTS, fail_on="send")
    gid = detect.start_group(conn, spec, "admin")
    detect.run_group(conn, gid, spec, zap, Model(), _kb(tmp_path), resolver=PIN, fetch=_fetch, sleep=lambda s: None)
    g = conn.execute("SELECT * FROM eval_groups WHERE id = ?", (gid,)).fetchone()
    assert g["state"] == "failed" and "ZAP went away" in g["error"]
    assert zap.options == (35, False)
    assert conn.execute("SELECT COUNT(*) FROM eval_runs").fetchone()[0] == 0


def test_runs_are_refused_without_frozen_matching_ground_truth_or_while_one_runs(files):
    tmp_path, _, out = files
    conn = store.connect(tmp_path / "eval.db")
    spec = _spec(out)
    with pytest.raises(detect.RunRefused, match="not frozen"):
        detect.start_group(conn, spec, "admin")
    gt.freeze(conn, "t", out, target="t", version="1", source="test")
    with pytest.raises(detect.RunRefused, match="hash mismatch"):
        detect.start_group(conn, dataclasses.replace(spec, gt_sha256="0" * 64), "admin")
    detect.start_group(conn, spec, "admin")
    with pytest.raises(detect.RunRefused, match="already in progress"):
        detect.start_group(conn, spec, "admin")
    assert store.recover(conn) == 0          # its process (this one) is alive: left alone
    conn.execute("UPDATE eval_groups SET runner_pid = 2147483646")
    assert store.recover(conn) == 1          # a process that no longer exists: marked failed


def test_a_non_lab_target_is_refused_before_any_request(files):
    tmp_path, _, out = files
    conn = _frozen(tmp_path, out)
    spec = dataclasses.replace(_spec(out), origin="https://example.com/")
    zap = FakeZap(ALERTS)
    gid = detect.start_group(conn, spec, "admin")
    detect.run_group(conn, gid, spec, zap, Model(), _kb(tmp_path), resolver=PIN, fetch=_fetch, sleep=lambda s: None)
    g = conn.execute("SELECT * FROM eval_groups WHERE id = ?", (gid,)).fetchone()
    assert g["state"] == "failed" and "allowlist" in g["error"] and zap.sent == []


def test_the_preregistered_spec_records_the_rules_hash():
    cfg = prereg.BENCHMARK_S200.config()
    assert len(cfg["rules_sha256"]) == 64 and cfg["ai"]["prompt_version"] == analysis.PROMPT_VERSION
    assert "burp" in cfg["not_run"] and cfg["zap"]["injectable_add"] == 12


# ---- built-in fetch keeps a truncated body ----------------------------------------------------------------


def test_pinned_fetch_keeps_what_arrived_when_a_chunked_body_is_cut(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n"
                  b"5\r\nhello\r\n20\r\nonly part")
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", f"127.0.0.1:{port}")
    origin = f"http://127.0.0.1:{port}/"
    try:
        r = pinned_fetch(Target(origin, frozenset({"127.0.0.1"})), "GET", origin + "x")
    finally:
        srv.close()
    assert r.status == 200 and r.body.startswith("hello")


# ---- the Detection accuracy page and its run button -------------------------------------------------------

from test_web import PW, _csrf, env, sign_in  # noqa: E402,F401


def test_page_and_preregistered_run_button(env, tmp_path, monkeypatch):
    from triage.web import auth
    app, users, _ = env
    spec = prereg.BENCHMARK_S200
    c = app.test_client()
    sign_in(c, users)
    page = c.get("/evaluation").get_data(as_text=True)
    assert "<h1>Detection accuracy</h1>" in page and "No finished detection run" in page
    assert "is not frozen yet" in page and "disabled" in page                       # nothing to run until frozen
    r = c.post("/evaluation/run", data={"csrf": _csrf(c, "/evaluation"), "spec": spec.id})
    assert r.status_code == 302 and store.connect(app.config["EVAL_DB"]).execute("SELECT COUNT(*) FROM eval_groups").fetchone()[0] == 0
    assert c.post("/evaluation/run", data={"csrf": _csrf(c, "/evaluation"), "spec": "made-up"}).status_code == 400
    assert c.post("/evaluation/run", data={"spec": spec.id}).status_code in (400, 403)   # no CSRF token

    conn = store.connect(app.config["EVAL_DB"])
    gt.freeze(conn, spec.gt_set, ROOT / spec.gt_csv, target="t", version="1.2", source="OWASP")
    monkeypatch.chdir(ROOT)
    model = Model()
    app.config.update(EVAL_ZAP_FACTORY=lambda: FakeZap(ALERTS), RAG_CLIENT_FACTORY=lambda: model,
                      KNOWLEDGE_DB=str(_kb(tmp_path)),
                      EVAL_RUN_KW={"resolver": PIN, "fetch": _fetch, "sleep": lambda s: None,
                                   "tls": lambda t: {"version": "TLSv1.3", "verified": True, "error": ""}})
    threads = []
    import threading
    real = threading.Thread.start
    monkeypatch.setattr(threading.Thread, "start", lambda self: threads.append(self) or real(self))
    r = c.post("/evaluation/run", data={"csrf": _csrf(c, "/evaluation"), "spec": spec.id})
    assert r.status_code == 302
    for t in threads:
        t.join(60)
    g = conn.execute("SELECT * FROM eval_groups").fetchone()
    assert g["state"] == "done", g["error"]
    page = c.get("/evaluation").get_data(as_text=True)
    assert "Not run: Burp Suite Community has no scanner" in page
    assert "Framework with AI" in page and "fc7540a04c14e0976062aa627172cf4f06a0440d05ee9091024c546327b5de53" in page
    assert "H6: framework with AI compared with ZAP alone" in page and "p = " in page and "%</td>" in page
    ev = [r["event"] for r in auth.connect(users).execute("SELECT event FROM audit")]
    assert "eval_start" in ev

    # a viewer can read the results but cannot start a run
    uc = auth.connect(users)
    auth.create_user(uc, "bob", PW, "viewer", must_change=False)
    b = app.test_client()
    sign_in(b, users, "bob", PW)
    page = b.get("/evaluation").get_data(as_text=True)
    assert "Framework with AI" in page and "Start a pre-registered run" not in page
    assert b.post("/evaluation/run", data={"csrf": _csrf(b, "/evaluation"), "spec": spec.id}).status_code == 403
    assert conn.execute("SELECT COUNT(*) FROM eval_groups").fetchone()[0] == 1
