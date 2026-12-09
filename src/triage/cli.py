"""Command line entry point: `triage <command>`. Run `triage -h` for the list.

The pipeline, in order:

  import-zap REPORT        ZAP JSON report -> register (FR1: counts must match)
  import-burp ITEMS.xml    Burp saved items -> new manual findings or verification evidence (FR2)
  build-set                de-duplicate everything imported into the working set (FR3)
  label-sheet              CSV to fill in by hand while verifying in Burp Repeater
  freeze LABELS.csv        hash the labels, store them, log the hash (FR4)
  relabel-sheet            25% sample to re-label a week later (label consistency)
  label-kappa RELABEL.csv  Cohen's kappa between the frozen labels and the re-labels
  check-llm                confirm Ollama is local and list models (NFR1)
  show-prompt FINDING_ID   print the B and C prompts for one finding
  evaluate --model M       conditions B and C x repeats, logged (FR5-FR7); --pilot N for Week 6
  export-blind --model M   blind scoring sheet, round 1 (FR8)
  export-rescore           25% re-score sheet, round 2, for kappa
  import-scores SHEET.csv  read filled scores back
  results --model M        SQ1-SQ4 tables
  report --model M         triage report (FR9)

Knowledge base and retrieval (separate from the frozen experiment):
  kb-import FILE           add curated records (JSON or CSV) to data/knowledge.db
  kb-fetch SOURCE          download a pinned public source (cwe, capec, wstg, cheatsheets, top10, nvd)
  kb-ingest SOURCE         parse and chunk a fetched source into the knowledge base
  kb-freeze                freeze the knowledge snapshot hash before a Condition D experiment
  kb-build                 build the search index (--embedder hashing | llama)
  kb-stats                 what the knowledge base holds
  kb-search "QUERY"        retrieve the closest records
  rag-analyse --model M    condition D: triage with retrieved knowledge, stored apart from B and C
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from triage import dedup, register, secretstore
from triage.parsers import burp, zap

LABEL_COLUMNS = ["finding_id", "source", "name", "method", "url", "parameter", "cwe",
                 "scanner_risk", "scanner_confidence", "label", "wstg_test", "notes", "labelled_at"]
VALID_LABELS = {"genuine", "false_positive", "unverifiable"}


def _default_num_ctx() -> int:
    try:
        value = int(os.environ.get("TRIAGE_NUM_CTX", "4096"))
    except ValueError:
        return 4096
    return value if value > 0 else 4096


def _conn(args):
    return register.connect(args.db)


def cmd_import_zap(args) -> int:
    data = json.loads(Path(args.report).read_text(encoding="utf-8"))
    found = zap.parse_report(data)
    expected = zap.count_instances(data)
    print(f"alert instances in report: {expected}")
    print(f"findings imported:         {len(found)}")
    if len(found) != expected:
        print("FR1 FAIL: import count differs from export count", file=sys.stderr)
        return 1
    print("by scanner risk:", dict(Counter(f.scanner_risk for f in found)))
    with_http = sum(1 for f in found if any(e.kind == "response_headers" for e in f.evidence))
    print(f"with request/response evidence: {with_http}")
    if with_http == 0:
        print("note: no HTTP evidence; use a traditional-json-plus report (lab/plans/)")
    register.add_raw_findings(_conn(args), found, str(args.report))
    print(f"stored in {args.db}")
    return 0


def cmd_import_burp(args) -> int:
    new, verif = burp.load_saved_items(args.items)
    conn = _conn(args)
    register.add_raw_findings(conn, new, str(args.items))
    register.add_verification_items(conn, verif)
    print(f"new manual findings: {len(new)}; verification items linked to findings: {len(verif)}")
    return 0


def cmd_build_set(args) -> int:
    conn = _conn(args)
    raw = register.raw_findings(conn)
    kept, merged = dedup.merge(raw)
    if args.drop_informational:
        before = len(kept)
        kept = [f for f in kept if f.scanner_risk != "Informational"]
        print(f"dropped {before - len(kept)} informational findings")
    register.replace_working_set(conn, kept)
    print(f"raw findings: {len(raw)}; merged as duplicates: {merged}; working set: {len(kept)}")
    print("by source:", dict(Counter(f.source.value for f in kept)))
    return 0


def cmd_label_sheet(args) -> int:
    found = register.findings(_conn(args))
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"{out} exists; refusing to overwrite labels (use --force)", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=LABEL_COLUMNS)
        w.writeheader()
        for f in found:
            w.writerow({"finding_id": f.id, "source": f.source.value, "name": f.name, "method": f.method,
                        "url": f.url, "parameter": f.parameter, "cwe": f.cwe or "",
                        "scanner_risk": f.scanner_risk or "", "scanner_confidence": f.scanner_confidence or ""})
    print(f"wrote {len(found)} rows to {out}")
    return 0


def cmd_freeze(args) -> int:
    path = Path(args.labels)
    with path.open(newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if (r.get("label") or "").strip()]
    for r in rows:
        r["label"] = r["label"].strip()
    bad = [r["finding_id"] for r in rows if r["label"] not in VALID_LABELS]
    if bad:
        print(f"{len(bad)} rows have an invalid label, e.g. {bad[:3]}", file=sys.stderr)
        return 1
    conn = _conn(args)
    known = {f.id for f in register.findings(conn)}
    unknown = [r["finding_id"] for r in rows if r["finding_id"] not in known]
    if unknown:
        print(f"{len(unknown)} labelled ids are not in the working set, e.g. {unknown[:3]}", file=sys.stderr)
        return 1
    if len(rows) < args.minimum:
        print(f"only {len(rows)} labelled findings; the proposal's minimum is {args.minimum}", file=sys.stderr)
        return 1
    if register.labels_sha256(conn) and not args.force:
        print("labels are already frozen; refreezing after model runs breaks the design (use --force "
              "only before any evaluation run, and log why)", file=sys.stderr)
        return 1
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    register.store_labels(conn, rows, digest)
    counts = Counter(r["label"] for r in rows)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    line = f"- {stamp}: FROZE {path} sha256={digest} n={len(rows)} {dict(counts)}\n"
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a", encoding="utf-8") as fh:
        fh.write(line)
    print(line.strip())
    return 0


def cmd_relabel_sheet(args) -> int:
    import random

    conn = _conn(args)
    ids = sorted(register.labels(conn))
    if not ids:
        print("freeze the labels first", file=sys.stderr)
        return 1
    found = {f.id: f for f in register.findings(conn, ids=ids)}
    pick = random.Random(args.seed).sample(ids, max(1, round(len(ids) * args.fraction)))
    out = Path(args.out)
    if out.exists():
        print(f"{out} exists; refusing to overwrite", file=sys.stderr)
        return 1
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["finding_id", "name", "method", "url", "parameter", "label"])
        w.writeheader()
        for fid in pick:
            f = found[fid]
            w.writerow({"finding_id": fid, "name": f.name, "method": f.method, "url": f.url,
                        "parameter": f.parameter})
    print(f"wrote {len(pick)} findings to {out}; re-verify and label them without opening labels.csv")
    return 0


def cmd_label_kappa(args) -> int:
    from triage.metrics import cohen_kappa

    frozen = register.labels(_conn(args))
    rows = [r for r in csv.DictReader(open(args.relabels, newline="", encoding="utf-8"))
            if (r.get("label") or "").strip()]
    pairs = [(frozen[r["finding_id"]], r["label"].strip()) for r in rows if r["finding_id"] in frozen]
    k = cohen_kappa([a for a, _ in pairs], [b for _, b in pairs])
    agree = sum(a == b for a, b in pairs)
    print(f"re-labelled {len(pairs)}; agreement {agree}/{len(pairs)}; Cohen's kappa = {k:.2f} (target 0.6+)")
    return 0


def cmd_check_llm(args) -> int:
    import urllib.error

    from triage.llm import make_client

    client = make_client(args.api, args.url)
    kind = type(client).__name__
    try:
        models = client.list_models()
    except urllib.error.URLError as exc:
        print(f"cannot reach the model server at {client.base_url}: {exc.reason}. Is it running, "
              "and listening on an address this machine can reach?", file=sys.stderr)
        return 1
    print(f"{kind} at {client.base_url} passed the local-only check. Models:")
    for m in models:
        print(f"  {m['name']:60} {m['digest'][:19]}  {m['size'] / 1e9:.1f} GB")
    print("Use the name exactly as shown with --model.")
    return 0


def cmd_show_prompt(args) -> int:
    from triage import prompts

    found = register.findings(_conn(args), ids=[args.finding_id])
    if not found:
        print("no such finding in the working set", file=sys.stderr)
        return 1
    for c in ("B", "C"):
        system, user = prompts.build(c, found[0])
        print(f"===== condition {c} (prompt v{prompts.PROMPT_VERSION}) =====\n{user}\n")
    print(f"===== shared system prompt =====\n{system}")
    return 0


def cmd_evaluate(args) -> int:
    from triage import evaluate
    from triage.llm import make_client

    n = evaluate.run(_conn(args), make_client(), args.model, conditions=tuple(args.conditions),
                     repeats=args.repeats, temperature=args.temperature, seed_base=args.seed,
                     num_ctx=args.num_ctx, pilot=args.pilot is not None, pilot_n=args.pilot or 10)
    print(f"stored {n} new outputs")
    return 0


def cmd_export_blind(args) -> int:
    from triage import scoring

    path = scoring.export_blind(_conn(args), args.model, args.out_dir, n_findings=args.n, seed=args.seed)
    print(f"wrote {path} (and the reading pack beside it). Score it, then `triage import-scores {path}`")
    return 0


def cmd_export_rescore(args) -> int:
    from triage import scoring

    path = scoring.export_rescore(_conn(args), args.out_dir)
    print(f"wrote {path}")
    return 0


def cmd_import_scores(args) -> int:
    from triage import scoring

    n = scoring.import_scores(_conn(args), args.sheet)
    print(f"imported {n} scores")
    return 0


def cmd_results(args) -> int:
    from triage import results

    print(f"wrote {results.build(_conn(args), args.model, args.out_dir)}")
    return 0


def cmd_report(args) -> int:
    from triage import report

    print(f"wrote {report.build(_conn(args), args.model, args.out, args.condition)}")
    return 0


def cmd_kb_import(args) -> int:
    from triage import kb

    conn = kb.connect(args.kb)
    try:
        n, problems = kb.import_file(conn, args.file, replace_source=args.replace_source)
    except kb.KBError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"imported {n} records into {args.kb}")
    for p in problems:
        print(f"  skipped: {p}", file=sys.stderr)
    return 0 if not problems else 2


def cmd_kb_build(args) -> int:
    from triage import embed, kb

    conn = kb.connect(args.kb)
    n = kb.build_index(conn, embed.HashingEmbedder() if args.embedder == "hashing" else embed.LlamaEmbedder(args.url or "http://127.0.0.1:8080"))
    print(f"indexed {n} records with the {args.embedder} embedder")
    return 0


def cmd_kb_fetch(args) -> int:
    from triage import kbsources

    try:
        entry = kbsources.fetch(args.source, args.raw, ref=args.ref)
    except (kbsources.SourceError, OSError) as exc:
        print(f"fetch failed: {exc}", file=sys.stderr)
        return 1
    size = sum(f["bytes"] for f in entry["files"].values())
    print(f"fetched {entry['title']} ({entry['ref']}): {len(entry['files'])} file(s), {size} bytes, "
          f"licence {entry['licence']}; recorded in {args.raw}/manifest.json")
    return 0


def cmd_kb_ingest(args) -> int:
    from triage import kb, kbsources

    try:
        records, report = kbsources.parse(args.source, args.raw)
    except kbsources.SourceError as exc:
        print(exc, file=sys.stderr)
        return 1
    if not records:
        print(f"{report.source} {report.ref}: nothing to import (0 records); existing records are kept")
        for s in report.skipped or []:
            print(f"  {s}")
        return 0
    try:
        n, problems = kb.import_records(kb.connect(args.kb), records, f"kbsources:{args.source}", replace_source=True)
    except kb.KBError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{report.source} {report.ref}: {report.documents} documents -> {n} records imported into {args.kb}")
    print(f"  cleaning: {report.dropped_code_blocks} code blocks, {report.dropped_payload_lines} payload-like lines and "
          f"{report.dropped_lab_lines} lab-target lines removed")
    for s in report.skipped or []:
        print(f"  skipped: {s}")
    for p in problems:
        print(f"  refused: {p}", file=sys.stderr)
    if n:
        print("run `triage kb-build` to rebuild the index")
    return 0 if not problems else 2


def cmd_kb_freeze(args) -> int:
    from triage import kb

    conn = kb.connect(args.kb)
    try:
        if args.unfreeze is not None:
            kb.unfreeze(conn, args.unfreeze)
            print("knowledge base reopened; the reason is in the freeze log (kb_meta.freeze_log)")
            return 0
        if args.show:
            print(json.dumps({"frozen": kb.frozen(conn), "current_snapshot": kb.content_revision(conn)}, indent=2))
            return 0
        rec = kb.freeze(conn, args.note or "")
    except kb.KBError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"frozen: snapshot {rec['snapshot']} ({rec['records']} records) at {rec['frozen_at']}")
    print("record this hash in the project log; imports are now refused")
    return 0


def cmd_kb_stats(args) -> int:
    from triage import kb

    for k, v in kb.stats(kb.connect(args.kb)).items():
        print(f"{k}: {v}")
    return 0


def cmd_kb_search(args) -> int:
    from triage import kb

    try:
        hits = kb.search(kb.connect(args.kb), args.query, args.k, category=args.category,
                         exclude_tags=kb.parse_tags(args.exclude_tags or "none"))
    except kb.KBError as exc:
        print(exc, file=sys.stderr)
        return 1
    for h in hits:
        print(f"{h.score:.2f}  {h.record.id:22} {h.record.title}  [{h.record.source}; {h.record.source_tag}]  ({h.why})")
    if not hits:
        print("no record is close enough")
    return 0


def cmd_rag_analyse(args) -> int:
    from triage import analysis, kb, rag
    from triage.llm import make_client

    try:
        excluded = kb.parse_tags(args.exclude_tags)
    except kb.KBError as exc:
        print(exc, file=sys.stderr)
        return 1
    n = rag.run(_conn(args), kb.connect(args.kb), make_client(args.api, args.url), args.model,
                ids=args.ids or None, k=args.k, temperature=args.temperature, seed=args.seed,
                num_ctx=args.num_ctx, exclude_tags=excluded)
    print(f"stored {n} new RAG analyses (condition D, prompt {analysis.PROMPT_VERSION}, knowledge excluded: "
          f"{kb.tags_label(excluded)}); the register is unchanged")
    return 0


def cmd_gt_build_benchmark(args) -> int:
    from triage.evalv2 import groundtruth as gt

    cases = gt.benchmark_cases(args.expected, args.crawler)
    cats = tuple(c.strip() for c in args.categories.split(",") if c.strip())
    sub = gt.stratified_subset(cases, cats, args.per_class, args.seed)
    header = [f"OWASP Benchmark subset: {len(sub)} of {len(cases)} cases; categories {', '.join(cats)}; "
              f"{args.per_class} vulnerable + {args.per_class} safe each; seed {args.seed}.",
              f"Labels: {args.expected}, sha256 {gt.sha256_file(args.expected)}; not written by this project.",
              f"Requests: {args.crawler}, sha256 {gt.sha256_file(args.crawler)}."]
    Path(args.out).write_text(gt.to_csv(sub, header), encoding="utf-8")
    print(f"wrote {args.out}: {len(sub)} items, sha256 {gt.sha256_file(args.out)}")
    return 0


def cmd_gt_freeze(args) -> int:
    from triage.evalv2 import groundtruth as gt, store

    try:
        sid = gt.freeze(store.connect(args.db), args.name, args.csv, target=args.target, version=args.version,
                        source=args.source, selection=args.selection or "")
    except gt.GroundTruthError as exc:
        print(exc, file=sys.stderr)
        return 1
    s = gt.gt_set(store.connect(args.db), args.name)
    print(f"frozen ground-truth set {args.name} (id {sid}): {s['item_count']} items, sha256 {s['sha256']}")
    return 0


def cmd_eval_detect(args) -> int:
    from triage import llm, zapapi
    from triage.evalv2 import detect, prereg, store

    try:
        spec = prereg.get(args.spec)
    except KeyError as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.show:
        print(prereg.describe(spec))
        return 0
    conn = store.connect(args.db)
    store.recover(conn)
    try:
        gid = detect.start_group(conn, spec, args.user)
    except detect.RunRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"evaluation group {gid} started ({spec.id}); progress in {args.db} (eval_log)")
    zap = zapapi.ZapClient(os.environ.get("TRIAGE_ZAP_URL", "http://127.0.0.1:8090"), secretstore.get("TRIAGE_ZAP_KEY"),
                           timeout_s=120)
    detect.run_group(conn, gid, spec, zap, llm.make_client(), args.kb)
    g = conn.execute("SELECT state, error FROM eval_groups WHERE id = ?", (gid,)).fetchone()
    for line in conn.execute("SELECT message FROM eval_log WHERE group_id = ? ORDER BY id", (gid,)):
        print(" ", line[0])
    print(f"group {gid}: {g['state']}" + (f" ({g['error']})" if g["error"] else ""))
    return 0 if g["state"] == "done" else 1


def cmd_secrets_init(args) -> int:
    """Module 10: create or complete the secrets file outside the project, then encrypt stored MFA secrets."""
    from triage.web import auth
    origin = secretstore.init(kali_env=Path(args.kali_env), old_flask_key=Path(args.old_flask_key))
    print(f"secrets file: {secretstore.path()} (mode 600)")
    for name, where in origin.items():
        print(f"  {name}: {where}")              # where each value came from; never the value
    if Path(args.users_db).exists():
        c = auth.connect(args.users_db)          # connect() encrypts any MFA secret still in clear
        n = c.execute("SELECT COUNT(*) FROM users WHERE totp_secret LIKE 'fernet:%'").fetchone()[0]
        print(f"  MFA secrets encrypted in {args.users_db}: {n}")
    if Path(args.old_flask_key).exists():
        print(f"  {args.old_flask_key} is no longer used (its key is in the secrets file); remove it.")
    print("Remove TRIAGE_ZAP_KEY and TRIAGE_DVWA_DB_PASSWORD lines from kali.env; it sources the secrets file.")
    return 0


def cmd_db_versions(args) -> int:
    """Module 10: applied migrations (schema_version) of each dashboard database."""
    import sqlite3

    from triage import migrate
    for path in args.dbs:
        if not Path(path).exists():
            print(f"{path}: missing")
            continue
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            rows = c.execute("SELECT version, name, sha256, applied_at, note FROM schema_version ORDER BY version").fetchall()
        except sqlite3.Error:
            rows = None
        print(f"{path}: user_version {migrate.version(c)}")
        for r in rows or []:
            print(f"  {r[0]:>4} {r[1]:<36} {r[2][:12]}  {r[3]}  {r[4]}")
        if rows is None:
            print("  no schema_version table yet (it is created the next time the program opens the database)")
        c.close()
    return 0


def cmd_doctor(args) -> int:
    """Health check of the whole setup, each problem with the command that fixes it."""
    from triage import doctor
    checks = doctor.run(services=not args.offline)
    print(doctor.render(checks, colour=sys.stdout.isatty()))
    return 1 if any(c.status == doctor.FAIL for c in checks) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="triage", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=register.DEFAULT_DB, help="register file (default data/register.db)")
    p.add_argument("--kb", default="data/knowledge.db", help="knowledge base file (default data/knowledge.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("import-zap", help="import a ZAP JSON report")
    s.add_argument("report")
    s.set_defaults(func=cmd_import_zap)

    s = sub.add_parser("import-burp", help="import Burp saved items XML")
    s.add_argument("items")
    s.set_defaults(func=cmd_import_burp)

    s = sub.add_parser("build-set", help="de-duplicate imported findings into the working set")
    s.add_argument("--drop-informational", action="store_true",
                   help="leave out ZAP Informational alerts (state it in the report if you use it)")
    s.set_defaults(func=cmd_build_set)

    s = sub.add_parser("label-sheet", help="write a CSV labelling sheet")
    s.add_argument("--out", default="data/labels.csv")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_label_sheet)

    s = sub.add_parser("freeze", help="hash and store the labelled set (FR4)")
    s.add_argument("labels")
    s.add_argument("--log", default="docs/project_log.md")
    s.add_argument("--minimum", type=int, default=50)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_freeze)

    s = sub.add_parser("relabel-sheet", help="sample of findings to re-label for kappa")
    s.add_argument("--out", default="data/relabel.csv")
    s.add_argument("--fraction", type=float, default=0.25)
    s.add_argument("--seed", type=int, default=99)
    s.set_defaults(func=cmd_relabel_sheet)

    s = sub.add_parser("label-kappa", help="kappa between frozen labels and re-labels")
    s.add_argument("relabels")
    s.set_defaults(func=cmd_label_kappa)

    s = sub.add_parser("check-llm", help="check the local model server and list models")
    s.add_argument("--url")
    s.add_argument("--api", choices=["ollama", "openai"])
    s.set_defaults(func=cmd_check_llm)

    s = sub.add_parser("show-prompt", help="print the B and C prompts for one finding")
    s.add_argument("finding_id")
    s.set_defaults(func=cmd_show_prompt)

    s = sub.add_parser("evaluate", help="run conditions x repeats on one model")
    s.add_argument("--model", required=True)
    s.add_argument("--conditions", nargs="+", default=["B", "C"], choices=["B", "C"])
    s.add_argument("--repeats", type=int, default=3)
    s.add_argument("--temperature", type=float, default=0.2)
    s.add_argument("--seed", type=int, default=1000)
    s.add_argument("--num-ctx", type=int, default=_default_num_ctx())
    s.add_argument("--pilot", type=int, metavar="N", help="pilot run on N findings, ignored by results")
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("kb-import", help="import curated knowledge records")
    s.add_argument("file")
    s.add_argument("--replace-source", action="store_true",
                   help="remove records previously imported from this file if they are no longer present")
    s.set_defaults(func=cmd_kb_import)

    s = sub.add_parser("kb-fetch", help="download a pinned public knowledge source into data/kb/raw")
    s.add_argument("source", choices=["cwe", "capec", "wstg", "cheatsheets", "top10", "nvd"])
    s.add_argument("--raw", default="data/kb/raw", help="raw download folder (default data/kb/raw)")
    s.add_argument("--ref", help="wstg: tag or 40-character commit (default v4.2); cheatsheets: commit")
    s.set_defaults(func=cmd_kb_fetch)

    s = sub.add_parser("kb-ingest", help="parse and chunk a fetched source into the knowledge base")
    s.add_argument("source", choices=["cwe", "capec", "wstg", "cheatsheets", "top10", "nvd"])
    s.add_argument("--raw", default="data/kb/raw", help="raw download folder (default data/kb/raw)")
    s.set_defaults(func=cmd_kb_ingest)

    s = sub.add_parser("kb-build", help="build the knowledge search index")
    s.add_argument("--embedder", default="hashing", choices=["hashing", "llama"])
    s.add_argument("--url", help="local llama-server address, for --embedder llama")
    s.set_defaults(func=cmd_kb_build)

    s = sub.add_parser("kb-freeze", help="freeze the knowledge-base snapshot for an experiment (Phase 4 gate)")
    s.add_argument("--note", help="why and for which experiment, stored with the freeze")
    s.add_argument("--show", action="store_true", help="show the freeze record and the current snapshot hash")
    s.add_argument("--unfreeze", metavar="REASON", help="reopen a frozen knowledge base; the reason is logged")
    s.set_defaults(func=cmd_kb_freeze)

    s = sub.add_parser("kb-stats", help="knowledge base summary")
    s.set_defaults(func=cmd_kb_stats)

    s = sub.add_parser("kb-search", help="retrieve knowledge records for a query")
    s.add_argument("query")
    s.add_argument("-k", type=int, default=3)
    s.add_argument("--category")
    s.add_argument("--exclude-tags", default="",
                   help="comma-separated source tags to leave out, e.g. juice-shop,dvwa (default: none)")
    s.set_defaults(func=cmd_kb_search)

    s = sub.add_parser("rag-analyse", help="condition D: triage with retrieved knowledge")
    s.add_argument("--model", required=True)
    s.add_argument("--url")
    s.add_argument("--api", choices=["ollama", "openai"])
    s.add_argument("--ids", nargs="*")
    s.add_argument("-k", type=int, default=3)
    s.add_argument("--temperature", type=float, default=0.2)
    s.add_argument("--seed", type=int, default=1000)
    s.add_argument("--num-ctx", type=int, default=_default_num_ctx())
    s.add_argument("--exclude-tags", default=None,
                   help="contamination guard: comma-separated knowledge source tags never retrieved "
                        "(default juice-shop,dvwa; 'none' to exclude nothing)")
    s.set_defaults(func=cmd_rag_analyse)

    s = sub.add_parser("export-blind", help="blind scoring sheet, round 1 (FR8)")
    s.add_argument("--model", required=True)
    s.add_argument("--n", type=int, default=30)
    s.add_argument("--seed", type=int, default=2026)
    s.add_argument("--out-dir", default="scoring")
    s.set_defaults(func=cmd_export_blind)

    s = sub.add_parser("export-rescore", help="25%% re-score sheet, round 2")
    s.add_argument("--out-dir", default="scoring")
    s.set_defaults(func=cmd_export_rescore)

    s = sub.add_parser("import-scores", help="import a filled scoring sheet")
    s.add_argument("sheet")
    s.set_defaults(func=cmd_import_scores)

    s = sub.add_parser("results", help="write SQ1-SQ4 results tables")
    s.add_argument("--model", required=True)
    s.add_argument("--out-dir", default="results")
    s.set_defaults(func=cmd_results)

    s = sub.add_parser("report", help="write the triage report (FR9)")
    s.add_argument("--model", required=True)
    s.add_argument("--condition", default="C", choices=["B", "C"])
    s.add_argument("--out", default="results/triage_report.md")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("gt-build-benchmark", help="Module 6: stratified OWASP Benchmark ground-truth subset (CSV)")
    s.add_argument("--expected", default="data/groundtruth/owasp-benchmark-1.2/expectedresults-1.2.csv")
    s.add_argument("--crawler", default="data/groundtruth/owasp-benchmark-1.2/benchmark-crawler-http.xml")
    s.add_argument("--categories", default="sqli,xss,cmdi,pathtraver,securecookie")
    s.add_argument("--per-class", type=int, default=20)
    s.add_argument("--seed", type=int, default=2026)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_gt_build_benchmark)

    s = sub.add_parser("gt-freeze", help="Module 6: freeze a ground-truth CSV (sha256) into data/evaluation.db")
    s.add_argument("--db", default="data/evaluation.db")
    s.add_argument("--name", required=True)
    s.add_argument("--csv", required=True)
    s.add_argument("--target", required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--source", required=True)
    s.add_argument("--selection", default="")
    s.set_defaults(func=cmd_gt_freeze)

    s = sub.add_parser("eval-detect", help="Module 6: run a pre-registered detection evaluation")
    s.add_argument("--spec", required=True)
    s.add_argument("--db", default="data/evaluation.db")
    s.add_argument("--kb", default="data/knowledge.db")
    s.add_argument("--user", default="cli")
    s.add_argument("--show", action="store_true", help="print the pre-registered spec and stop")
    s.set_defaults(func=cmd_eval_detect)

    s = sub.add_parser("secrets-init", help="Module 10: create ~/.config/triagelens/secrets.env and encrypt MFA secrets")
    s.add_argument("--kali-env", default="kali.env")
    s.add_argument("--old-flask-key", default="data/web_secret.key")
    s.add_argument("--users-db", default="data/web_users.db")
    s.set_defaults(func=cmd_secrets_init)

    s = sub.add_parser("db-versions", help="Module 10: show the applied migrations of the dashboard databases")
    s.add_argument("dbs", nargs="*", default=["data/scans.db", "data/uploads.db", "data/knowledge.db",
                                              "data/evaluation.db", "data/web_users.db"])
    s.set_defaults(func=cmd_db_versions)

    s = sub.add_parser("doctor", help="check Python, memory, config, secrets, databases, frozen data, lab, ZAP and model")
    s.add_argument("--offline", action="store_true", help="skip the network checks (lab, ZAP, model, Docker)")
    s.set_defaults(func=cmd_doctor)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
