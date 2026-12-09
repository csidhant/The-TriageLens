"""Executive summary and technical report for one scan (plan Module 5), generated from stored data only.

No model writes any of this text: the summary is built from counts, and the report lays out the three layers
(scanner evidence, AI interpretation labelled "AI, not verified", verification with who and when). The
citation checker is run again on every AI answer the report includes, so a stored answer whose quotes no
longer match the evidence is shown as failing.
"""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict

from triage import analysis, levels
from triage.findingtriage import to_finding
from triage import normalise
from triage.normalise import SEVERITIES

CLASS_ORDER = ("Confirmed",) + levels.LEVELS[1:] + (levels.NOT_ANALYSED,)
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def _recheck(rows_by_id: dict, f: dict) -> dict | None:
    a = f["ai"]
    if not a or not a["output"]:
        return None
    return analysis.recheck(to_finding(rows_by_id[f["id"]]), json.dumps(a["output"]))


def build(job, rows, layered: list[dict], events: list) -> dict:
    """Everything a report needs, as plain data (also the JSON download)."""
    rows_by_id = {r["id"]: r for r in rows}
    finals = Counter(f["decision"].final for f in layered)
    by = Counter(f["decision"].decided_by for f in layered if f["decision"].final == "Confirmed")
    sev = Counter(normalise.severity(f["severity"]) or f["severity"] for f in layered)
    analysed = [f for f in layered if f["ai"]]
    models = sorted({(f["ai"]["model"], f["ai"]["prompt_version"]) for f in analysed})
    rechecks = {f["id"]: _recheck(rows_by_id, f) for f in analysed}
    failing = sum(1 for c in rechecks.values() if c is not None and not c["passed"])
    rules = defaultdict(list)
    for f in layered:
        rules[(f["engine"], f["rule_id"])].append(f)
    groups = sorted(rules.values(), key=lambda fs: (min(_SEV_ORDER.get(x["severity"], 9) for x in fs), fs[0]["name"]))
    review = [f for f in sorted(layered, key=lambda f: (_SEV_ORDER.get(f["severity"], 9), CLASS_ORDER.index(f["decision"].final)))
              if f["decision"].final in ("Confirmed", "Likely", "Potential")]
    seen, first = set(), []
    for f in review:
        if (f["engine"], f["rule_id"]) not in seen:
            seen.add((f["engine"], f["rule_id"]))
            first.append(f)

    parts = [f"Scan #{job['id']} ({job['profile']}) of {job['origin']} was started by {job['username']} on "
             f"{(job['started_at'] or job['created_at'] or '')[:16].replace('T', ' ')} UTC and ended {job['state']}.",
             f"It produced {len(layered)} findings from {len(rules)} distinct rules: "
             + ", ".join(f"{sev[s]} {s}" for s in SEVERITIES if sev[s]) + "."]
    if layered:
        parts.append("Final classes: " + ", ".join(f"{finals[c]} {c}" for c in CLASS_ORDER if finals[c]) + ".")
        if finals["Confirmed"]:
            parts.append(f"Confirmed comes only from a deterministic verifier ({by['verifier']}) or a person "
                         f"({by['manual verification']}); the AI cannot confirm.")
        parts.append(f"The AI analysed {len(analysed)} of {len(layered)} findings"
                     + (f" ({', '.join(f'{m}, prompt {p}' for m, p in models)})" if models else "")
                     + "; its classes are advisory and can be wrong.")
        if failing:
            parts.append(f"{failing} AI answer(s) fail the citation check and are not relied on.")
        if finals["Needs Manual Verification"]:
            parts.append(f"{finals['Needs Manual Verification']} findings need a person to check them.")
        if first:
            parts.append("Review first: " + "; ".join(f"{f['name']} ({f['severity']}, {f['decision'].final})" for f in first[:3]) + ".")
    return {"job": {k: job[k] for k in ("id", "profile", "origin", "username", "state", "created_at", "started_at", "finished_at")},
            "executive_summary": " ".join(parts), "severity": {s: sev[s] for s in SEVERITIES},
            "classes": {c: finals[c] for c in CLASS_ORDER}, "confirmed_by": dict(by), "analysed": len(analysed),
            "models": [{"model": m, "prompt_version": p} for m, p in models], "citation_failures": failing,
            "method": [e["message"] for e in events if _method_line(e["message"])],
            "groups": [[_plain(f, rechecks.get(f["id"])) for f in g] for g in groups]}


def _method_line(msg: str) -> bool:
    return msg.startswith(("profile ", "context ", "active scan", "built-in checks [", "ZAP ", "saved ")) or "rules" in msg


def _plain(f: dict, recheck: dict | None) -> dict:
    d = f["decision"]
    ai = f["ai"]
    return {"id": f["id"], "name": f["name"], "engine": f["engine"], "rule_id": f["rule_id"], "category": f["category"],
            "severity": f["severity"], "confidence": f["confidence"], "url": f["url"], "param": f["param"],
            "cwe": f["cwe"], "wstg": f["wstg"], "owasp_top10": f["owasp_top10"], "remediation": f["remediation"],
            "evidence": {"request": f["evidence_request"], "response": f["evidence_response"], "match": f["evidence_match"]},
            "ai": None if ai is None else {"label": "AI, not verified", "level": ai["level"], "model": ai["model"],
                                           "prompt_version": ai["prompt_version"], "output": ai["output"], "flags": ai["flags"],
                                           "citation_check_now": recheck, "at": ai["at"]},
            "verifications": [{k: v[k] for k in ("kind", "result", "detail", "by_user", "at")} for v in f["verifications"]],
            "final": d.final, "decided_by": d.decided_by, "decided_by_who": d.who, "decided_at": d.when, "notes": d.notes,
            "hints": f["hints"], "prompt_injection_warnings": f.get("injection", [])}


def to_json(rep: dict) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=False)


def to_markdown(rep: dict, by: str) -> str:
    j = rep["job"]
    out = [f"# Technical report: scan #{j['id']}", "",
           f"Target {j['origin']} · profile {j['profile']} · started by {j['username']} · exported by {by}.", "",
           "Generated from stored data by code. AI text is marked **AI, not verified**.", "",
           "## Executive summary", "", rep["executive_summary"], "",
           "| Class | Findings |", "|---|---:|"] + [f"| {c} | {n} |" for c, n in rep["classes"].items() if n] + [
           "", "## Scope and method", ""] + [f"- {m}" for m in rep["method"]] + ["", "## Findings", ""]
    for g in rep["groups"]:
        f0 = g[0]
        out += [f"### {f0['name']} ({f0['severity']}, {f0['engine']}:{f0['rule_id']})", "",
                f"Category {f0['category']} · CWE {', '.join(map(str, f0['cwe'])) or '-'} · WSTG {', '.join(f0['wstg']) or '-'}"
                f" · Top 10 {', '.join(f0['owasp_top10']) or '-'} · {len(g)} instance(s)", ""]
        if f0["remediation"]:
            out += [f"Fix: {f0['remediation']}", ""]
        for f in g[:10]:
            out.append(f"- `{f['url'][:160]}`" + (f" param `{f['param']}`" if f["param"] else "")
                       + f": **{f['final']}** ({f['decided_by']}{', ' + f['decided_by_who'] if f['decided_by_who'] else ''})")
            if f["ai"]:
                o = f["ai"]["output"] or {}
                chk = f["ai"]["citation_check_now"]
                out.append(f"  - AI, not verified: {f['ai']['level']} ({f['ai']['model']}, {f['ai']['prompt_version']}); "
                           f"citation check now: {'passed' if chk and chk['passed'] else 'FAILED' if chk else 'no answer'}")
                if o:
                    out.append(f"  - AI explanation: {o.get('explanation', '')}")
                    if o.get("missing_evidence"):
                        out.append(f"  - AI says still missing: {'; '.join(o['missing_evidence'])}")
            for v in f["verifications"]:
                out.append(f"  - {'Verifier' if v['kind'] == 'verifier' else 'Manual verification'}: {v['result']} by {v['by_user']} "
                           f"at {v['at']}: {v['detail']}")
            for h in f["hints"]:
                out.append(f"  - Hint: {h}")
        if len(g) > 10:
            out.append(f"- ... {len(g) - 10} more instance(s) in the JSON export")
        out.append("")
    out += ["## Limitations", "",
            "- AI classes are advisory. Only a deterministic verifier or a person can mark a finding Confirmed.",
            "- A verifier result describes the target when the verifier ran, not when the scan ran.",
            "- Findings not analysed by the AI are shown as Not analysed, not guessed.", ""]
    return "\n".join(out)


def to_html(rep: dict, by: str) -> str:
    e = html.escape
    md = to_markdown(rep, by)
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Scan report</title>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<style>body{font-family:sans-serif;max-width:60rem;margin:2rem auto}pre{white-space:pre-wrap}</style></head>"
            f"<body><pre>{e(md)}</pre></body></html>")


# ---- SARIF 2.1.0 ------------------------------------------------------------------------------------
# For other tools: GitHub code scanning, DefectDojo, VS Code's SARIF viewer. Built from the same plain data as
# the JSON report, so it carries the three layers: scanner result, AI class (advisory) and the final class.

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "none"}
_SARIF_SCORE = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0", "Info": "0.0"}


def to_sarif(rep: dict, version: str = "") -> str:
    """The report as one SARIF run. Findings the final decision calls False Positive are kept, marked suppressed."""
    rules, results = {}, []
    for group in rep["groups"]:
        for f in group:
            rid = f"{f['engine']}:{f['rule_id']}"
            sev = normalise.severity(f["severity"]) or "Info"
            if rid not in rules:
                tags = ["security"] + [f"external/cwe/cwe-{c}" for c in f["cwe"]] + [f"owasp/{t}" for t in f["owasp_top10"]]
                rules[rid] = {"id": rid, "name": f["name"], "shortDescription": {"text": f["name"]},
                              "help": {"text": f["remediation"] or "See the finding's evidence."},
                              "properties": {"tags": tags, "security-severity": _SARIF_SCORE.get(sev, "0.0"),
                                             "category": f["category"], "wstg": f["wstg"]}}
            msg = f"{f['name']} at {f['url']}" + (f" (parameter {f['param']})" if f["param"] else "") + \
                  f". Final class: {f['final']} (decided by {f['decided_by']})."
            if f["ai"]:
                msg += f" AI class, not verified: {f['ai']['level']}."
            if f.get("prompt_injection_warnings"):
                msg += " Warning: the evidence contains text aimed at an AI (possible prompt injection)."
            res = {"ruleId": rid, "ruleIndex": list(rules).index(rid), "level": _SARIF_LEVEL.get(sev, "warning"),
                   "message": {"text": msg},
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["url"]}}}],
                   "partialFingerprints": {"triagelens/v1": f"{rid}|{f['url']}|{f['param']}"},
                   "properties": {"triagelens.id": f["id"], "severity": sev, "confidence": f["confidence"],
                                  "final_class": f["final"], "decided_by": f["decided_by"],
                                  "ai_class": f["ai"]["level"] if f["ai"] else None,
                                  "ai_model": f["ai"]["model"] if f["ai"] else None,
                                  "prompt_injection_warnings": [h["reason"] for h in f.get("prompt_injection_warnings", [])]}}
            if f["final"] == "False Positive":
                res["suppressions"] = [{"kind": "external", "justification": f"Final class False Positive ({f['decided_by']})"}]
            results.append(res)
    job = rep["job"]
    run = {"tool": {"driver": {"name": "TriageLens", "informationUri": "https://github.com/csidhant/The-TriageLens",
                               **({"version": version} if version else {}), "rules": list(rules.values())}},
           "automationDetails": {"id": f"triagelens/scan/{job['id']}"},
           "invocations": [{"executionSuccessful": job["state"] == "done",
                            **({"startTimeUtc": job["started_at"]} if job["started_at"] else {}),
                            **({"endTimeUtc": job["finished_at"]} if job["finished_at"] else {})}],
           "properties": {"origin": job["origin"], "profile": job["profile"], "started_by": job["username"],
                          "ai_note": "AI classes are advisory; only a deterministic verifier or a person sets Confirmed."},
           "results": results}
    return json.dumps({"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2, ensure_ascii=False)
