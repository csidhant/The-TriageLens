"""Tests for scanner comparison, categories and accuracy metrics (synthetic findings)."""

from triage import accuracy, compare
from triage.categories import categorise
from triage.schema import Evidence, Finding, SourceTool


def mk(fid, name, url, source="zap", cwe=None, param="", risk="Medium", conf="High", method="GET", ev=("request_line",)):
    return Finding(id=fid, source=SourceTool(source), name=name, url=url, method=method, parameter=param, cwe=cwe,
                   scanner_risk=risk, scanner_confidence=conf,
                   evidence=[Evidence(id=f"E{i + 1}", kind=k, text="x") for i, k in enumerate(ev)])


def test_categories_from_cwe_then_name():
    assert categorise(mk("a", "Anything", "http://h/", cwe=89)) == "SQL injection"
    assert categorise(mk("b", "Reflected XSS found", "http://h/")) == "Cross-site scripting"
    assert categorise(mk("c", "Content Security Policy (CSP) Header Not Set", "http://h/")) == "Security headers"
    assert categorise(mk("d", "Odd thing", "http://h/")) == "Other"


def u(f):
    from triage.scanfindings import from_finding
    return from_finding(f, "study-" + f.source.value)


def ev(text):
    return ("request_line", "scanner_evidence:" + text)


def mke(fid, name, url, source="zap", evidence="", **kw):
    f = mk(fid, name, url, source, **kw)
    if evidence:
        f.evidence.append(Evidence(id="E9", kind="scanner_evidence", text=evidence))
    return f


def test_matching_ignores_alert_name_and_host_and_scores_by_the_plan():
    a = mke("z1", "SQL Injection", "http://juice-shop:3000/rest/products/1/search", cwe=89, param="q",
            evidence="SQLITE_ERROR: near")
    b = mke("b1", "Injection in search box", "http://127.0.0.1:3000/rest/products/2/search", "burp", cwe=89, param="q",
            evidence="error: SQLITE_ERROR: near \"x\"")
    cmp = compare.compare([u(a)], [u(b)], "ZAP", "Burp")
    p = cmp.common[0]
    assert len(cmp.common) == 1 and not cmp.only_a and not cmp.only_b
    assert p.score == 1.0 and p.parts == compare.WEIGHTS
    assert p.why == "CWE-89, endpoint /rest/products/{id}/search, parameter q, evidence overlaps"


def test_score_parts():
    base = u(mk("z", "X", "http://h/a", cwe=79, param="q"))
    assert compare.score(base, u(mk("b", "Y", "http://h/a", "burp", cwe=79, param="q")))[0] == 0.9      # no evidence
    assert compare.score(base, u(mk("b", "Y", "http://h/b", "burp", cwe=79, param="q")))[0] == 0.6      # other endpoint
    assert compare.score(base, u(mk("b", "Y", "http://h/a", "burp", cwe=79, param="n")))[0] == 0.7      # other parameter
    assert compare.score(base, u(mk("b", "Y", "http://h/a", "burp", cwe=89, param="q")))[0] == 0.5      # other CWE and category
    # same category without the same CWE still earns the 0.4
    s, parts = compare.score(u(mk("z", "Cookie No HttpOnly Flag", "http://h/", cwe=1004)), u(mk("b", "Cookie without SameSite", "http://h/", "burp", cwe=1275)))
    assert parts.get("cwe_or_category") == 0.4 and s == 0.9


def test_same_name_different_endpoint_does_not_match():
    a = mk("z1", "SQL Injection", "http://h/a", cwe=89, param="q")
    b = mk("b1", "SQL Injection", "http://h/b", "burp", cwe=89, param="q")
    cmp = compare.compare([u(a)], [u(b)])
    assert not cmp.common and len(cmp.only_a) == 1 and len(cmp.only_b) == 1


def test_matching_is_one_to_one_and_best_first():
    a1 = mk("z1", "XSS", "http://h/s", cwe=79, param="q")
    a2 = mk("z2", "XSS", "http://h/s", cwe=79, param="")
    b1 = mk("b1", "XSS", "http://h/s", "burp", cwe=79, param="q")
    cmp = compare.compare([u(a2), u(a1)], [u(b1)])
    assert len(cmp.common) == 1 and cmp.common[0].a.ref == "z1" and cmp.only_a[0].ref == "z2"


def test_ties_prefer_same_cwe_then_closer_name():
    csp_z = mk("z1", "Content Security Policy (CSP) Header Not Set", "http://h/", cwe=693)
    xcto_z = mk("z2", "X-Content-Type-Options Header Missing", "http://h/", cwe=693)
    frame_z = mk("z3", "Missing Anti-clickjacking Header", "http://h/", cwe=1021)
    csp_b = mk("b1", "Content security policy not set", "http://h/", "burp", cwe=693)
    frame_b = mk("b2", "Frameable response (potential Clickjacking)", "http://h/", "burp", cwe=1021)
    cmp = compare.compare([u(xcto_z), u(frame_z), u(csp_z)], [u(frame_b), u(csp_b)])
    pairs = {p.a.ref: p.b.ref for p in cmp.common}
    assert pairs == {"z1": "b1", "z3": "b2"} and [f.ref for f in cmp.only_a] == ["z2"]


def test_severity_confidence_and_evidence_differences():
    a = mke("z1", "XSS", "http://h/s", cwe=79, param="q", risk="High", conf="High", evidence="<b>alpha-reflected-value</b>")
    b = mk("b1", "XSS", "http://h/s", "burp", cwe=79, param="q", risk="Medium", conf="Tentative", ev=())
    cmp = compare.compare([u(a)], [u(b)])
    p = cmp.common[0]
    assert p.severity_differs and p.confidence_differs and p.evidence_note == "only A has evidence"
    assert (p.a.severity, p.b.severity, p.a.confidence, p.b.confidence) == ("High", "Medium", "High", "Low")
    c = mke("b2", "XSS", "http://h/s", "burp", cwe=79, param="q", evidence="something else entirely")
    assert compare.compare([u(a)], [u(c)]).common[0].evidence_note == "the evidence strings differ"
    assert cmp.overlap == 1.0


def test_possible_false_positives_listed_with_reason():
    low = mk("z1", "Info leak", "http://h/x", cwe=538, conf="Low")
    fp = mk("z2", "Info leak 2", "http://h/y", cwe=538, conf="False Positive")
    sure = mk("z3", "Info leak 3", "http://h/z", cwe=538, conf="High")
    matched_low = mk("b1", "Leak", "http://h/z", "burp", cwe=538, conf="Tentative")
    manual = mk("b2", "Manual note", "http://h/m", "burp", cwe=538, conf=None)
    cmp = compare.compare([u(low), u(fp), u(sure)], [u(matched_low), u(manual)], "ZAP", "Burp")
    reasons = {f.ref: why for _s, f, why in cmp.possible_false_positives}
    assert reasons == {"z1": "found by one side only, with Low confidence",
                       "z2": "found by one side only, and the tool marked it as a false positive",
                       "b1": "matched, but this side rates it Low confidence"}           # no confidence given is not Low


def test_by_category_counts():
    a = [mk("z1", "XSS", "http://h/s", cwe=79, param="q"), mk("z2", "SQLi", "http://h/q", cwe=89, param="q")]
    b = [mk("b1", "XSS", "http://h/s", "burp", cwe=79, param="q")]
    rows = {r["category"]: r for r in compare.by_category(compare.compare([u(f) for f in a], [u(f) for f in b]))}
    assert rows["xss"]["common"] == 1 and rows["sqli"]["only_a"] == 1


def test_comparing_a_set_with_itself_is_100_percent_common():
    fs = [u(mk(f"z{i}", n, f"http://h/p{i % 3}", cwe=c, param=p)) for i, (n, c, p) in enumerate(
        [("XSS", 79, "q"), ("XSS", 79, "q"), ("SQLi", 89, "id"), ("CSP", 693, ""), ("Cookie", 1004, ""), ("Odd", None, "")])]
    cmp = compare.compare(fs, fs)
    assert len(cmp.common) == len(fs) and cmp.overlap == 1.0 and all(p.a is p.b for p in cmp.common)
    assert not cmp.severity_differences and not cmp.confidence_differences and not cmp.evidence_differences


def test_confusion_counts_and_formulas():
    c = accuracy.tally([("genuine", "genuine")] * 6 + [("genuine", "false_positive")] * 2 +
                       [("false_positive", "genuine")] * 3 + [("false_positive", "false_positive")] * 9 +
                       [("unverifiable", "genuine")])
    assert (c.tp, c.fn, c.fp, c.tn) == (6, 2, 3, 9)
    m = accuracy.metrics_of(c)
    assert m["n"] == 20 and m["accuracy"] == 15 / 20
    assert m["precision"] == 6 / 9 and m["recall"] == 6 / 8
    assert abs(m["f1"] - 2 * (6 / 9) * (6 / 8) / ((6 / 9) + (6 / 8))) < 1e-12
    assert m["fpr"] == 3 / 12 and m["fnr"] == 2 / 8


def test_uncertain_is_not_a_detection_and_is_counted():
    c = accuracy.tally([("genuine", "uncertain"), ("false_positive", "uncertain")])
    assert (c.tp, c.fn, c.fp, c.tn, c.uncertain) == (0, 1, 0, 1, 2)


def test_zero_denominators_give_none_not_zero():
    m = accuracy.metrics_of(accuracy.tally([]))
    assert all(m[k] is None for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr"))
    only_fp = accuracy.metrics_of(accuracy.tally([("false_positive", "false_positive")]))
    assert only_fp["recall"] is None and only_fp["precision"] is None and only_fp["fpr"] == 0.0


def test_evaluate_all_detectors_and_categories():
    fs = [mk("z1", "SQLi", "http://h/q", cwe=89, conf="High"), mk("z2", "Hdr", "http://h/", cwe=693, conf="Low")]
    labels = {"z1": "genuine", "z2": "false_positive"}
    verdicts = {"z1": {"B": "uncertain", "C": "genuine"}, "z2": {"B": "uncertain", "C": "genuine"}}
    r = accuracy.evaluate(fs, labels, verdicts)
    assert r["overall"]["scanner"]["accuracy"] == 1.0          # High -> genuine, Low -> false positive
    assert r["overall"]["framework"]["fp"] == 1 and r["overall"]["framework"]["recall"] == 1.0
    assert r["overall"]["C"]["fp"] == 1 and r["overall"]["B"]["uncertain"] == 2
    assert r["by_category"]["C"]["SQL injection"]["tp"] == 1
