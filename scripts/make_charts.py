#!/usr/bin/env python3
"""Draw the README charts from the stored detection run (read-only), as plain SVG files in docs/img/.

    .venv/bin/python scripts/make_charts.py            # latest finished run
    .venv/bin/python scripts/make_charts.py --group 1  # a given run

Every number comes from data/evaluation.db; nothing is typed in by hand. The database is opened read-only.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from triage.evalv2 import detect, metrics as em  # noqa: E402

OUT = ROOT / "docs" / "img"
FONT = "font-family='-apple-system,Segoe UI,Helvetica,Arial,sans-serif'"
INK, MUTED, BG, LINE = "#1f2937", "#6b7280", "#ffffff", "#e5e7eb"
TP, FN, FP, TN = "#16a34a", "#dc2626", "#f59e0b", "#94a3b8"
SYS = {"zap": ("ZAP alone", "#3b82f6"), "framework": ("Framework without AI", "#10b981"),
       "framework_ai": ("Framework with AI", "#f97316")}
CAT = {"cmdi": "Command injection", "pathtraver": "Path traversal", "securecookie": "Insecure cookie",
       "sqli": "SQL injection", "xss": "Cross-site scripting"}


def svg(w: int, h: int, body: str, title: str) -> str:
    return (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {w} {h}' width='{w}' height='{h}' {FONT} role='img'>"
            f"<title>{escape(title)}</title><rect width='{w}' height='{h}' rx='10' fill='{BG}' stroke='{LINE}'/>{body}</svg>\n")


def text(x, y, s, size=13, fill=INK, weight="normal", anchor="start") -> str:
    return f"<text x='{x:.1f}' y='{y:.1f}' font-size='{size}' fill='{fill}' font-weight='{weight}' text-anchor='{anchor}'>{escape(str(s))}</text>"


def bar(x, y, w, h, fill) -> str:
    return f"<rect x='{x:.1f}' y='{y:.1f}' width='{max(w, 0):.1f}' height='{h}' rx='3' fill='{fill}'/>" if w > 0 else ""


def pct(v) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def headline(m: em.Result, title: str) -> str:
    keys = (("recall", "Recall", "real bugs found"), ("precision", "Precision", "reports that were real"),
            ("fpr", "False-positive rate", "safe pages flagged"), ("accuracy", "Accuracy", "items judged right"),
            ("f1", "F1", "recall/precision balance"))
    w, h, col = 760, 166, 148
    body = text(20, 30, title, 15, weight="bold")
    for i, (k, name, hint) in enumerate(keys):
        x, v = 20 + i * col, m.values.get(k)
        colour = FP if k == "fpr" else "#3b82f6"
        body += text(x, 60, name.upper(), 10, MUTED, "bold")
        body += text(x, 92, pct(v), 26, INK, "bold")
        body += bar(x, 104, col - 20, 7, LINE) + bar(x, 104, (col - 20) * (v or 0), 7, colour)
        ci = m.ci.get(k)
        if ci:
            body += f"<rect x='{x + (col - 20) * ci[0]:.1f}' y='106.5' width='{max((col - 20) * (ci[1] - ci[0]), 1):.1f}' height='2' fill='{INK}' opacity='.55'/>"
        body += text(x, 132, hint, 11, MUTED)
        if ci:
            body += text(x, 148, f"95% CI {ci[0] * 100:.1f}–{ci[1] * 100:.1f}%", 10.5, MUTED)
    return svg(w, h, body, title)


def confusion(m: em.Result, vulnerable: int, safe: int) -> str:
    w, h = 460, 270
    body = text(20, 30, f"What happened to the {vulnerable + safe} test cases", 15, weight="bold")
    body += text(255, 58, "Reported", 12, MUTED, "bold", "middle") + text(375, 58, "Not reported", 12, MUTED, "bold", "middle")
    cells = ((m.tp, "found (TP)", TP, 195, 70), (m.fn, "missed (FN)", FN, 315, 70),
             (m.fp, "false alarm (FP)", FP, 195, 160), (m.tn, "left alone (TN)", TN, 315, 160))
    body += text(20, 110, "Vulnerable", 13, weight="bold") + text(20, 128, str(vulnerable), 12, MUTED)
    body += text(20, 200, "Safe", 13, weight="bold") + text(20, 218, str(safe), 12, MUTED)
    for n, label, colour, x, y in cells:
        body += f"<rect x='{x}' y='{y}' width='115' height='82' rx='8' fill='{colour}'/>"
        body += text(x + 57.5, y + 44, n, 28, "#ffffff", "bold", "middle") + text(x + 57.5, y + 66, label, 11, "#ffffff", anchor="middle")
    body += text(20, 260, "False alarms are alerts on no test case, so FP + TN can exceed the safe count.", 10.5, MUTED)
    return svg(w, h, body, "Confusion matrix")


def by_category(per_cat: dict[str, em.Result]) -> str:
    rows = sorted(per_cat)
    w, h = 620, 70 + len(rows) * 44 + 30
    body = text(20, 30, "By category: found vs missed", 15, weight="bold")
    body += text(190, 54, "vulnerable cases", 11, MUTED) + text(420, 54, "safe cases", 11, MUTED)
    for i, c in enumerate(rows):
        r, y = per_cat[c], 66 + i * 44
        body += text(20, y + 14, CAT.get(c, c), 13, weight="bold") + text(20, y + 30, f"recall {pct(r.values.get('recall'))}", 11, MUTED)
        vt, st = max(r.tp + r.fn, 1), max(r.tn + r.fp, 1)
        body += bar(190, y + 4, 210 * r.tp / vt, 20, TP) + bar(190 + 210 * r.tp / vt, y + 4, 210 * r.fn / vt, 20, FN)
        if r.tp:
            body += text(196, y + 19, r.tp, 12, "#ffffff", "bold")
        if r.fn:
            body += text(394, y + 19, r.fn, 12, "#ffffff", "bold", "end")
        body += bar(420, y + 4, 180 * r.tn / st, 20, TN) + bar(420 + 180 * r.tn / st, y + 4, 180 * r.fp / st, 20, FP)
        if r.tn:
            body += text(426, y + 19, r.tn, 12, "#ffffff", "bold")
        if r.fp and 180 * r.fp / st >= 16:
            body += text(596, y + 19, r.fp, 12, "#ffffff", "bold", "end")
    y = h - 20
    for j, (label, colour) in enumerate((("found", TP), ("missed", FN), ("left alone", TN), ("false alarm", FP))):
        body += f"<rect x='{20 + j * 110}' y='{y - 10}' width='11' height='11' rx='2' fill='{colour}'/>" + text(36 + j * 110, y, label, 12, MUTED)
    return svg(w, h, body, "Results by category")


def systems(rows: dict[str, em.Result]) -> str:
    keys = (("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"), ("fpr", "False-positive rate"))
    w, h = 620, 60 + len(keys) * 58 + 30
    body = text(20, 30, "Every system, every metric", 15, weight="bold")
    for i, (k, name) in enumerate(keys):
        y = 52 + i * 58
        body += text(20, y + 22, name, 13)
        for j, s in enumerate(x for x in SYS if x in rows):
            v = rows[s].values.get(k) or 0
            body += bar(170, y + j * 14, 360 * v, 11, SYS[s][1])
        top = next(iter(rows.values())).values.get(k)
        body += text(170 + 360 * (top or 0) + 8, y + 24, pct(top), 12, INK, "bold")
    y = h - 20
    for j, s in enumerate(x for x in SYS if x in rows):
        body += f"<rect x='{20 + j * 190}' y='{y - 10}' width='11' height='11' rx='2' fill='{SYS[s][1]}'/>" + text(36 + j * 190, y, SYS[s][0], 12, MUTED)
    return svg(w, h, body, "All systems compared")


def ai_classes(summary: dict) -> str:
    levels = summary.get("ai_levels", {}) or {}
    order = (("Likely", "#3b82f6"), ("Potential", "#f59e0b"), ("Needs Manual Verification", "#a855f7"), ("False Positive", "#64748b"))
    total = sum(levels.values()) or 1
    w, h = 620, 150
    body = text(20, 30, f"What the AI said about the {summary.get('analysed', total)} reported locations", 15, weight="bold")
    x = 20.0
    for name, colour in order:
        n = levels.get(name, 0)
        body += bar(x, 48, 580 * n / total, 30, colour)
        if n:
            body += text(x + 8, 68, n, 14, "#ffffff", "bold")
        x += 580 * n / total
    lx = 20
    for name, colour in order:
        label = f"{name} {levels.get(name, 0)}"
        body += f"<rect x='{lx}' y='94' width='11' height='11' rx='2' fill='{colour}'/>" + text(lx + 16, 104, label, 11.5, MUTED)
        lx += 16 + 7 * len(label) + 18
    body += text(20, 134, f"Findings the AI removed as false positives: {summary.get('removed_by_ai', 0)}", 12.5, INK, "bold")
    return svg(w, h, body, "AI classes")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=str(ROOT / "data" / "evaluation.db"))
    ap.add_argument("--group", type=int)
    a = ap.parse_args()
    conn = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    q = "SELECT * FROM eval_groups WHERE state = 'done'" + (" AND id = ?" if a.group else "") + " ORDER BY id DESC LIMIT 1"
    group = conn.execute(q, (a.group,) if a.group else ()).fetchone()
    if group is None:
        print("No finished detection run stored; nothing drawn.", file=sys.stderr)
        return 1
    res = detect.results_for(conn, group["id"])
    rows = {s: em.from_outcomes(res[s]["outcomes"]) for s in SYS if s in res}
    main_sys = "framework_ai" if "framework_ai" in rows else next(iter(rows))
    m = rows[main_sys]
    items = conn.execute("SELECT is_vulnerable FROM gt_items WHERE set_id = ?", (group["set_id"],)).fetchall()
    vulnerable = sum(1 for i in items if i["is_vulnerable"])
    OUT.mkdir(parents=True, exist_ok=True)
    files = {
        "detection-headline.svg": headline(m, f"Detection run #{group['id']} · {SYS[main_sys][0]} · {group['started_at'][:10]}"),
        "detection-confusion.svg": confusion(m, vulnerable, len(items) - vulnerable),
        "detection-by-category.svg": by_category(em.by_category(res[main_sys]["outcomes"])),
        "detection-systems.svg": systems(rows),
    }
    if "framework_ai" in res:
        files["detection-ai-classes.svg"] = ai_classes(res["framework_ai"]["summary"])
    for name, content in files.items():
        (OUT / name).write_text(content, encoding="utf-8")
        print("wrote", (OUT / name).relative_to(ROOT))
    print(json.dumps({"group": group["id"], "tp": m.tp, "fp": m.fp, "tn": m.tn, "fn": m.fn}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
