"""Downloads: CSV and Markdown versions of what the dashboard shows. Text is built here, by code."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from triage import levels
from triage.categories import categorise


def safe_cell(value) -> str:
    """Stop spreadsheet formula injection: a cell starting with = + - @ tab or CR is prefixed with an apostrophe."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv(header: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return buf.getvalue()


def triage_csv(rows: list[levels.Row]) -> str:
    return _csv(["finding_id", "name", "method", "url", "parameter", "category", "scanner_risk", "scanner_confidence",
                 "ai_level", "ai_confidence", "manual_label", "final_level", "decided_by", "notes"],
                [[r.finding.id, r.finding.name, r.finding.method, r.finding.url, r.finding.parameter, r.category,
                  r.finding.scanner_risk, r.finding.scanner_confidence, r.ai_level,
                  "" if r.confidence is None else f"{r.confidence:.2f}", r.manual_label or "", r.final, r.decided_by,
                  "; ".join(r.flags)] for r in rows])


def findings_csv(findings) -> str:
    return _csv(["finding_id", "name", "method", "url", "parameter", "cwe", "category", "scanner_risk", "scanner_confidence"],
                [[f.id, f.name, f.method, f.url, f.parameter, f.cwe or "", categorise(f), f.scanner_risk, f.scanner_confidence]
                 for f in findings])


def summary_markdown(summ: dict, rows: list[levels.Row], label: str, by: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# Triage summary", "", f"Generated {stamp} by {by} from the dashboard. Source: {label}.", "",
           "## Executive summary", "", summ["text"], "",
           "The text above is produced by code from the counts below. 'Confirmed' means a person verified the finding; "
           "all other levels are the AI's advisory interpretation and can be wrong.", "",
           "## Counts by level", "", "| Level | Findings |", "|---|---|"]
    out += [f"| {l} | {n} |" for l, n in summ["counts"].items()]
    if summ["by_category"]:
        out += ["", "## By category", "", "| Category | " + " | ".join(levels.LEVELS) + " |", "|---|" + "---|" * len(levels.LEVELS)]
        out += [f"| {c} | " + " | ".join(str(v[l]) for l in levels.LEVELS) + " |" for c, v in summ["by_category"].items()]
    if summ["priority"]:
        out += ["", "## Review first", ""]
        out += [f"- {r.finding.name} ({r.final}, scanner risk {r.finding.scanner_risk or 'n/a'}): `{r.finding.method} {r.finding.url[:90]}`"
                for r in summ["priority"]]
    out += ["", "## All findings", "", "| Finding | Scanner | AI | Manual | Final |", "|---|---|---|---|---|"]
    for r in rows:
        name = r.finding.name.replace("|", "/")
        out.append(f"| {name} | {r.finding.scanner_risk or '-'} | {r.ai_level} | {(r.manual_label or 'not verified').replace('_', ' ')} | {r.final} |")
    return "\n".join(out) + "\n"


def summary_html(summ: dict, rows: list[levels.Row], label: str, by: str) -> str:
    """A self-contained, print-friendly page. Every value is escaped; there is no script."""
    from html import escape as e
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    css = ("body{font:14px/1.5 system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#111}"
           "table{border-collapse:collapse;width:100%;margin:1em 0}th,td{border:1px solid #bbb;padding:4px 8px;text-align:left;vertical-align:top}"
           "th{background:#eee}h1,h2{margin-top:1.4em}.small{font-size:12px;color:#555}@media print{a{color:#000;text-decoration:none}}")
    h = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Triage summary</title><style>{css}</style></head><body>",
         "<h1>Triage summary</h1>", f"<p class='small'>Generated {e(stamp)} by {e(by)} from the dashboard. Source: {e(label)}.</p>",
         "<h2>Executive summary</h2>", f"<p>{e(summ['text'])}</p>",
         "<p class='small'>Produced by code from the counts below. 'Confirmed' means a person verified the finding; all other levels are the AI's advisory interpretation and can be wrong.</p>",
         "<h2>Counts by level</h2><table><tr><th>Level</th><th>Findings</th></tr>"]
    h += [f"<tr><td>{e(l)}</td><td>{n}</td></tr>" for l, n in summ["counts"].items()] + ["</table>"]
    if summ["priority"]:
        h.append("<h2>Review first</h2><ul>" + "".join(
            f"<li>{e(r.finding.name)} ({e(r.final)}, scanner risk {e(r.finding.scanner_risk or 'n/a')}) <span class='small'>{e(r.finding.method)} {e(r.finding.url[:90])}</span></li>"
            for r in summ["priority"]) + "</ul>")
    h.append("<h2>All findings</h2><table><tr><th>Finding</th><th>Scanner</th><th>AI</th><th>Manual</th><th>Final</th></tr>")
    for r in rows:
        h.append(f"<tr><td>{e(r.finding.name)}<br><span class='small'>{e(r.category)}</span></td><td>{e(r.finding.scanner_risk or '-')}</td>"
                 f"<td>{e(r.ai_level)}</td><td>{e((r.manual_label or 'not verified').replace('_', ' '))}</td><td><b>{e(r.final)}</b></td></tr>")
    h.append("</table></body></html>")
    return "".join(h)
