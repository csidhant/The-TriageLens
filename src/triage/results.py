"""Results tables for SQ1 to SQ4 (proposal 8.3), written as Markdown + CSV.

`triage results --model <name>` writes results/results_<model>.md and
results/per_finding_<model>.csv. Paste the tables into the report; the CSV is
for your own checks and charts.
"""

from __future__ import annotations

import csv
import sqlite3
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from triage import metrics, register, scoring
from triage.parsers.zap import condition_a_verdict


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def _ci(ci: tuple) -> str:
    return f"[{_pct(ci[0])}, {_pct(ci[1])}]"


def _p(p: float) -> str:
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def build(conn: sqlite3.Connection, model: str, out_dir: str | Path = "results") -> Path:
    labels = register.labels(conn)
    findings = {f.id: f for f in register.findings(conn)}
    rows = register.outputs(conn, model)
    if not rows:
        raise RuntimeError(f"no non-pilot outputs for model {model}")
    pf = metrics.per_finding(rows, labels)
    conds = sorted({c for c, _ in pf})
    scorable = [fid for fid, lab in labels.items() if lab in metrics.CLASSES and fid in findings]

    md: list[str] = [f"# Results: {model}", ""]
    run_info = conn.execute(
        "SELECT DISTINCT prompt_version, temperature, model_digest, labels_sha256 FROM runs "
        "WHERE model = ? AND is_pilot = 0", (model,)).fetchall()
    for ri in run_info:
        md.append(f"Prompt version {ri['prompt_version']}, temperature {ri['temperature']}, "
                  f"model digest `{(ri['model_digest'] or '')[:19]}`, labels sha256 `{(ri['labels_sha256'] or '')[:16]}`.")
    lab_counts = Counter(labels.values())
    md += ["", f"Labelled findings: {dict(lab_counts)}. Accuracy uses the {len(scorable)} "
           "genuine or false-positive findings; unverifiable ones are excluded.", ""]

    # ---- SQ1 ----
    preds: dict[str, dict[str, str]] = defaultdict(dict)
    for (c, fid), s in pf.items():
        preds[c][fid] = s["majority"]
    a_ids = [fid for fid in scorable if condition_a_verdict(findings[fid]) is not None]
    preds["A"] = {fid: condition_a_verdict(findings[fid]) for fid in a_ids}

    md += ["## SQ1: triage accuracy", "",
           "| Condition | n | Accuracy (95% CI) | Abstained | FP precision | FP recall | Macro-F1 |",
           "|---|---|---|---|---|---|---|"]
    correct_vec: dict[str, dict[str, bool]] = {}
    for c in ["A", *conds]:
        ids = [fid for fid in scorable if fid in preds[c]]
        pairs = [(labels[fid], preds[c][fid]) for fid in ids]
        m = metrics.classification(pairs)
        correct_vec[c] = {fid: labels[fid] == preds[c][fid] for fid in ids}
        ci = metrics.bootstrap_ci([float(v) for v in correct_vec[c].values()])
        md.append(f"| {c} | {m.n} | {_pct(m.accuracy)} {_ci(ci)} | {_pct(m.abstained)} | "
                  f"{_pct(m.precision_fp)} | {_pct(m.recall_fp)} | {m.macro_f1:.3f} |")
    md += ["", "A = ZAP confidence (ZAP findings only), B = ungrounded, C = grounded. "
           "LLM verdicts are the majority of the repeats.", ""]

    md += ["### Confusion matrices (rows = true label)", ""]
    for c in ["A", *conds]:
        ids = [fid for fid in scorable if fid in preds[c]]
        m = metrics.classification([(labels[fid], preds[c][fid]) for fid in ids])
        md += [f"**{c}**", "", "| true \\ predicted | genuine | false_positive | uncertain |", "|---|---|---|---|"]
        for t in metrics.CLASSES:
            row = m.confusion.get(t, {})
            md.append(f"| {t} | {row.get('genuine', 0)} | {row.get('false_positive', 0)} | {row.get('uncertain', 0)} |")
        md.append("")

    if {"B", "C"} <= set(conds):
        both = [fid for fid in scorable if fid in correct_vec["B"] and fid in correct_vec["C"]]
        mc = metrics.mcnemar_exact([correct_vec["B"][f] for f in both], [correct_vec["C"][f] for f in both])
        diff = [float(correct_vec["C"][f]) - float(correct_vec["B"][f]) for f in both]
        dci = metrics.bootstrap_ci(diff)
        md += ["### H2: B vs C accuracy (paired)", "",
               f"McNemar exact test on {len(both)} findings: B right only = {mc['b_x_only']}, "
               f"C right only = {mc['c_y_only']}, p = {_p(mc['p_value'])}, "
               f"odds ratio (C vs B) = {mc['odds_ratio_y_vs_x']:.2f}. "
               f"Accuracy difference C minus B = {_pct(statistics.mean(diff) if diff else 0)} "
               f"(95% bootstrap CI {_ci(dci)}).", ""]

    # ---- SQ2 automatic ----
    md += ["## SQ2: unsupported claims", "", "### Automatic (citation checker, all outputs)", "",
           "| Condition | Outputs | Valid | With a checker failure | Mean failure rate per finding |",
           "|---|---|---|---|---|"]
    for c in conds:
        rs = [r for r in rows if r["condition"] == c]
        valid = [r for r in rs if r["valid"]]
        failing = sum(1 for (cc, _), s in pf.items() if cc == c and s["any_checker_failure"])
        nf = sum(1 for cc, _ in pf if cc == c)
        mean_rate = statistics.mean(s["auto_rate"] for (cc, _), s in pf.items() if cc == c)
        md.append(f"| {c} | {len(rs)} | {len(valid)} | {failing}/{nf} findings | {_pct(mean_rate)} |")
    md += ["", "The checker only sees citations and quotations. Condition B has no evidence to cite, "
           "so its automatic rate is not comparable; H1 is tested on the manual rates below.", ""]

    # ---- SQ2 manual ----
    s1 = scoring.scored(conn, 1)
    if s1:
        per: dict = defaultdict(dict)
        qual: dict = defaultdict(list)
        for r in s1:
            rate = r["claims_unsupported"] / r["claims_total"] if r["claims_total"] else 0.0
            per[r["finding_id"]][r["condition"]] = rate
            qual[r["condition"]].append(r)
        md += ["### Manual (blind sample)", "",
               "| Condition | Outputs | Unsupported / all claims | Correctness (0-2) | Evidence support (0-2) | Remediation (0-2) |",
               "|---|---|---|---|---|---|"]
        for c in sorted(qual):
            q = qual[c]
            tot = sum(r["claims_total"] for r in q)
            uns = sum(r["claims_unsupported"] for r in q)
            md.append(f"| {c} | {len(q)} | {uns}/{tot} ({_pct(uns / tot if tot else 0)}) | "
                      f"{statistics.mean(r['correctness'] for r in q):.2f} | "
                      f"{statistics.mean(r['evidence_support'] for r in q):.2f} | "
                      f"{statistics.mean(r['remediation'] for r in q):.2f} |")
        paired = [f for f, d in per.items() if {"B", "C"} <= set(d)]
        if paired:
            w = metrics.wilcoxon_signed_rank([per[f]["B"] for f in paired], [per[f]["C"] for f in paired])
            md += ["", f"**H1** Wilcoxon signed-rank on per-finding unsupported-claim rates, B vs C, "
                   f"n = {len(paired)} ({w['n_nonzero']} non-zero differences): p = {_p(w['p_value'])}, "
                   f"rank-biserial r = {w['rank_biserial']:.2f} (negative means C has fewer unsupported "
                   f"claims). Method: {w['method']}.", ""]
        errs = Counter(e for r in s1 for e in (r["error_types"] or "").split(";") if e)
        by_cond = {c: Counter(e for r in qual[c] for e in (r["error_types"] or "").split(";") if e) for c in qual}
        md += ["### Error taxonomy (manual sample)", "", "| Error type | " + " | ".join(sorted(qual)) + " | Total |",
               "|---|" + "---|" * (len(qual) + 1)]
        for e in sorted(scoring.ERROR_TYPES):
            md.append(f"| {e} | " + " | ".join(str(by_cond[c][e]) for c in sorted(qual)) + f" | {errs[e]} |")
        md.append("")

        s2 = scoring.scored(conn, 2)
        if s2:
            first = {(r["run_id"], r["finding_id"]): r for r in s1}
            pairs = [(first[(r["run_id"], r["finding_id"])], r) for r in s2 if (r["run_id"], r["finding_id"]) in first]
            md += ["### Intra-rater agreement (re-score)", "", "| Score | n | Cohen's kappa |", "|---|---|---|"]
            for col in ("correctness", "evidence_support", "remediation"):
                k = metrics.cohen_kappa([a[col] for a, _ in pairs], [b[col] for _, b in pairs])
                md.append(f"| {col} | {len(pairs)} | {k:.2f} |")
            md += ["", "Target: 0.6 or above.", ""]
    else:
        md += ["Manual scores not imported yet (`triage export-blind`, then `triage import-scores`).", ""]

    # ---- SQ3 ----
    md += ["## SQ3: stability", "", "| Condition | Findings | Same verdict in every repeat |", "|---|---|---|"]
    for c in conds:
        ss = [s for (cc, _), s in pf.items() if cc == c]
        md.append(f"| {c} | {len(ss)} | {_pct(sum(s['stable'] for s in ss) / len(ss))} |")
    others = [m for m in register.models(conn) if m != model]
    for other in others:
        opf = metrics.per_finding(register.outputs(conn, other), labels)
        for c in conds:
            common = [fid for (cc, fid) in pf if cc == c and (c, fid) in opf]
            if common:
                agree = sum(pf[(c, f)]["majority"] == opf[(c, f)]["majority"] for f in common) / len(common)
                md.append(f"\nAgreement with {other}, condition {c}: {_pct(agree)} of {len(common)} findings.")
    md.append("")

    # ---- SQ4 ----
    md += ["## SQ4: cost", "", "| Condition | Median s per output | Mean s | Invalid JSON (after retry) | Needed a retry |",
           "|---|---|---|---|---|"]
    for c in conds:
        rs = [r for r in rows if r["condition"] == c]
        lat = [r["latency_s"] for r in rs]
        md.append(f"| {c} | {statistics.median(lat):.1f} | {statistics.mean(lat):.1f} | "
                  f"{_pct(sum(1 for r in rs if not r['valid']) / len(rs))} | "
                  f"{_pct(sum(1 for r in rs if r['attempts'] > 1) / len(rs))} |")
    md += ["", "Record GPU memory from `nvidia-smi` during the run by hand; it is not measured here.", ""]

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    safe = model.replace(":", "_").replace("/", "_")
    path = out / f"results_{safe}.md"
    path.write_text("\n".join(md), encoding="utf-8")
    with (out / f"per_finding_{safe}.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["finding_id", "label", "A", *[f"{c}_majority" for c in conds],
                    *[f"{c}_stable" for c in conds], *[f"{c}_auto_rate" for c in conds]])
        for fid in sorted(findings):
            if fid not in labels:
                continue
            w.writerow([fid, labels[fid], preds["A"].get(fid, ""),
                        *[pf.get((c, fid), {}).get("majority", "") for c in conds],
                        *[pf.get((c, fid), {}).get("stable", "") for c in conds],
                        *[round(pf.get((c, fid), {}).get("auto_rate", 0), 3) for c in conds]])
    return path
