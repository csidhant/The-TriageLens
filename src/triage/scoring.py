"""Blind manual scoring (FR8; proposal 8.2 and 8.3).

export_blind: picks a stratified random sample of findings (default 30,
stratified by label), takes repeat 1 of condition B and condition C for each,
shuffles the 60 outputs, gives each a random blind id, and writes:

  scoring/round1_sheet.csv   one row per output: what to read + empty score columns
  scoring/round1_pack.md     the same outputs laid out for reading

The condition is never written to these files; the mapping lives in the
register's blind_key table. Don't open it until scoring is done.

export_rescore: at least a week later, re-exports 25% of the round-1 outputs
under new blind ids (round 2) for the intra-rater kappa.

import_scores: reads a filled sheet back into manual_scores.

Score columns (rubric in docs/scoring_guide.md):
  correctness, evidence_support, remediation   0, 1 or 2
  claims_total, claims_unsupported             counts
  error_types   ; separated, from: fabricated_evidence, wrong_class, wrong_remediation, overconfident
"""

from __future__ import annotations

import csv
import json
import random
import secrets
import sqlite3
from collections import defaultdict
from pathlib import Path

from triage import register

SCORE_COLUMNS = ["correctness", "evidence_support", "remediation", "claims_total",
                 "claims_unsupported", "error_types"]
ERROR_TYPES = {"fabricated_evidence", "wrong_class", "wrong_remediation", "overconfident"}


def _stratified_sample(ids_by_label: dict[str, list[str]], n: int, rng: random.Random) -> list[str]:
    total = sum(len(v) for v in ids_by_label.values())
    if n >= total:
        return [i for v in ids_by_label.values() for i in v]
    picked: list[str] = []
    labels = sorted(ids_by_label)
    quotas = {lab: round(n * len(ids_by_label[lab]) / total) for lab in labels}
    while sum(quotas.values()) > n:
        quotas[max(quotas, key=quotas.get)] -= 1
    while sum(quotas.values()) < n:
        quotas[max(labels, key=lambda l: len(ids_by_label[l]) - quotas[l])] += 1
    for lab in labels:
        picked += rng.sample(sorted(ids_by_label[lab]), min(quotas[lab], len(ids_by_label[lab])))
    return picked


def _write_sheet(conn: sqlite3.Connection, items: list[dict], out_dir: Path, rnd: int) -> Path:
    findings = {f.id: f for f in register.findings(conn)}
    out_dir.mkdir(parents=True, exist_ok=True)
    sheet = out_dir / f"round{rnd}_sheet.csv"
    pack = out_dir / f"round{rnd}_pack.md"
    with sheet.open("w", newline="", encoding="utf-8") as fh, pack.open("w", encoding="utf-8") as md:
        w = csv.DictWriter(fh, fieldnames=["blind_id", "finding", "verdict", "explanation",
                                           "quotations", "model_remediation", *SCORE_COLUMNS])
        w.writeheader()
        md.write(f"# Blind scoring pack, round {rnd}\n\nScore each output in the CSV sheet using "
                 "docs/scoring_guide.md. Evidence is shown so you can judge support.\n\n")
        for it in items:
            f = findings[it["finding_id"]]
            out = json.loads(it["parsed_json"]) if it["parsed_json"] else {}
            quotes = "; ".join(f'{q["evidence_id"]}: "{q["text"]}"' for q in out.get("quotations", []))
            w.writerow({"blind_id": it["blind_id"], "finding": f"{f.name} | {f.method} {f.url}",
                        "verdict": out.get("verdict", "INVALID OUTPUT"),
                        "explanation": out.get("explanation", it["raw"][:500]),
                        "quotations": quotes, "model_remediation": out.get("remediation", "")})
            md.write(f"## {it['blind_id']}\n\n**Finding:** {f.name}, `{f.method} {f.url}`\n\n")
            md.write("**Evidence:**\n\n")
            for e in f.evidence:
                md.write(f"- {e.id} ({e.kind}):\n\n```\n{e.text}\n```\n")
            md.write(f"\n**Model output:**\n\n```json\n{json.dumps(out, indent=2) if out else it['raw']}\n```\n\n")
    return sheet


def export_blind(conn: sqlite3.Connection, model: str, out_dir: str | Path = "scoring", *,
                 n_findings: int = 30, seed: int = 2026) -> Path:
    if conn.execute("SELECT COUNT(*) FROM blind_key WHERE round = 1").fetchone()[0]:
        raise RuntimeError("round 1 already exported; scoring must use one fixed sample")
    labels = register.labels(conn)
    rows = [r for r in register.outputs(conn, model) if r["repeat"] == 1]
    have = defaultdict(dict)
    for r in rows:
        have[r["finding_id"]][r["condition"]] = r
    eligible = [fid for fid, c in have.items() if {"B", "C"} <= set(c) and labels.get(fid) != "unverifiable"]
    by_label: dict[str, list[str]] = defaultdict(list)
    for fid in eligible:
        by_label[labels.get(fid, "unlabelled")].append(fid)
    rng = random.Random(seed)
    sample = _stratified_sample(by_label, n_findings, rng)
    items = []
    for fid in sample:
        for cond in ("B", "C"):
            r = have[fid][cond]
            items.append({"blind_id": f"S{secrets.token_hex(3).upper()}", "run_id": r["run_id"],
                          "finding_id": fid, "condition": cond, "parsed_json": r["parsed_json"],
                          "raw": r["raw"] or ""})
    rng.shuffle(items)
    conn.executemany("INSERT INTO blind_key VALUES (?, 1, ?, ?, ?)",
                     [(i["blind_id"], i["run_id"], i["finding_id"], i["condition"]) for i in items])
    conn.commit()
    return _write_sheet(conn, items, Path(out_dir), 1)


def export_rescore(conn: sqlite3.Connection, out_dir: str | Path = "scoring", *,
                   fraction: float = 0.25, seed: int = 2027) -> Path:
    if conn.execute("SELECT COUNT(*) FROM blind_key WHERE round = 2").fetchone()[0]:
        raise RuntimeError("round 2 already exported")
    first = conn.execute("SELECT * FROM blind_key WHERE round = 1 ORDER BY blind_id").fetchall()
    if not first:
        raise RuntimeError("export and score round 1 first")
    rng = random.Random(seed)
    chosen = rng.sample(first, max(1, round(len(first) * fraction)))
    items = []
    for k in chosen:
        o = conn.execute("SELECT parsed_json, raw FROM outputs WHERE run_id = ? AND finding_id = ?",
                         (k["run_id"], k["finding_id"])).fetchone()
        items.append({"blind_id": f"R{secrets.token_hex(3).upper()}", "run_id": k["run_id"],
                      "finding_id": k["finding_id"], "condition": k["condition"],
                      "parsed_json": o["parsed_json"], "raw": o["raw"] or ""})
    rng.shuffle(items)
    conn.executemany("INSERT INTO blind_key VALUES (?, 2, ?, ?, ?)",
                     [(i["blind_id"], i["run_id"], i["finding_id"], i["condition"]) for i in items])
    conn.commit()
    return _write_sheet(conn, items, Path(out_dir), 2)


def _int(v: str, name: str, lo: int, hi: int | None) -> int:
    try:
        x = int(str(v).strip())
    except ValueError:
        raise ValueError(f"{name} must be a whole number, got {v!r}") from None
    if x < lo or (hi is not None and x > hi):
        raise ValueError(f"{name}={x} out of range")
    return x


def import_scores(conn: sqlite3.Connection, sheet: str | Path) -> int:
    rows = list(csv.DictReader(open(sheet, newline="", encoding="utf-8")))
    known = {r["blind_id"]: r["round"] for r in conn.execute("SELECT blind_id, round FROM blind_key")}
    records = []
    for r in rows:
        bid = r["blind_id"]
        if bid not in known:
            raise ValueError(f"unknown blind id {bid}")
        total = _int(r["claims_total"], "claims_total", 0, None)
        uns = _int(r["claims_unsupported"], "claims_unsupported", 0, total)
        errs = [e.strip() for e in (r.get("error_types") or "").split(";") if e.strip()]
        bad = set(errs) - ERROR_TYPES
        if bad:
            raise ValueError(f"{bid}: unknown error types {bad}")
        records.append((bid, known[bid], _int(r["correctness"], "correctness", 0, 2),
                        _int(r["evidence_support"], "evidence_support", 0, 2),
                        _int(r["remediation"], "remediation", 0, 2), total, uns, ";".join(errs),
                        register.now()))
    conn.executemany("INSERT OR REPLACE INTO manual_scores VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", records)
    conn.commit()
    return len(records)


def scored(conn: sqlite3.Connection, rnd: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT k.*, s.* FROM blind_key k JOIN manual_scores s USING (blind_id) WHERE k.round = ?",
        (rnd,)).fetchall()
