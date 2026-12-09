"""The detection run for one pre-registered spec (prereg.py): one scan, scored as three systems.

Steps, each logged to eval_log:
 1. Checks: the spec exists; the ground truth is frozen and its hash matches the file and the spec; the target is
    on the lab allowlist and resolves to a private address (scanguard), which is pinned for the run.
 2. ZAP: fresh session, context limited to the origin, one normal request per item sent through ZAP (the
    Benchmark crawler's request shape), passive scan, then the default active policy with cookie and header
    injection added. ZAP's injection options are restored afterwards, even after a failure.
 3. Built-in checks on the item URLs (GET only).
 4. Every alert is read back (no per-rule cap: a detection count needs all of them); HTTP messages are fetched for
    scored findings, as evidence for the AI.
 5. AI pipeline (analysis.analyse_one, prompt rag-2.0) on one representative per match key; its class can never
    be Confirmed and only False Positive removes findings from framework_ai.
 6. Outcomes for zap, framework and framework_ai are stored in eval_results (insert-only). Metrics are computed
    from them when shown.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import urllib.parse
from collections import Counter
from typing import Callable

from triage import analysis, findingtriage, kb, scancats, scanguard
from triage.engines.base import Target
from triage.engines.builtin_engine import BuiltinEngine, pinned_fetch, tls_probe
from triage.engines.zap_engine import ALERT_PAGE, SAFE_EXCLUDES
from triage.evalv2 import groundtruth, match, store
from triage.evalv2.prereg import Spec
from triage.scanfindings import from_zap_alert

MAX_ALERTS = 100000
MAX_MESSAGES = 5000


class RunRefused(RuntimeError):
    pass


def raw_request(item, origin: str) -> str:
    """One request as the Benchmark crawler builds it: GET with the query if there are query inputs, else a form POST;
    headers and cookies added. Values are the benign defaults from the Benchmark's own crawler file."""
    inputs = json.loads(item["inputs"]) if isinstance(item["inputs"], str) else item["inputs"]
    host = urllib.parse.urlsplit(origin).netloc
    q = [(n, v) for loc, n, v in inputs if loc == "getparam"]
    form = [(n, v) for loc, n, v in inputs if loc == "formparam"]
    headers = [(n, v) for loc, n, v in inputs if loc == "header"]
    cookies = [f"{n}={urllib.parse.quote(v, safe='')}" for loc, n, v in inputs if loc == "cookie"]
    url = origin.rstrip("/") + item["url"]
    lines = []
    body = ""
    if q:
        lines.append(f"GET {url}?{urllib.parse.urlencode(q)} HTTP/1.1")
    else:
        lines.append(f"POST {url} HTTP/1.1")
        body = urllib.parse.urlencode(form)
    lines.append(f"Host: {host}")
    lines.append("Content-Type: application/x-www-form-urlencoded")
    for n, v in headers:
        if "\r" in n + v or "\n" in n + v:
            raise RunRefused(f"{item['item_key']}: header with a line break")
        lines.append(f"{n}: {v}")
    if cookies:
        lines.append("Cookie: " + "; ".join(cookies))
    if not q:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
    return "\r\n".join(lines) + "\r\n\r\n" + body


def seed_url(item, origin: str) -> str:
    inputs = json.loads(item["inputs"]) if isinstance(item["inputs"], str) else item["inputs"]
    q = [(n, v) for loc, n, v in inputs if loc == "getparam"]
    return origin.rstrip("/") + item["url"] + (f"?{urllib.parse.urlencode(q)}" if q else "")


def _save_findings(conn: sqlite3.Connection, group_id: int, findings) -> None:
    conn.executemany(
        "INSERT INTO eval_findings (group_id, job_id, engine, rule_id, name, category, mode, url, param, severity, confidence,"
        " evidence_request, evidence_response, evidence_match, remediation, cwe, http_method, tool_false_positive)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(group_id, group_id, f.engine, f.rule_id, f.name, f.category, f.mode, f.url, f.param, f.severity, f.confidence,
          f.evidence_request, f.evidence_response, f.evidence_match, f.remediation, json.dumps(f.cwe), f.http_method,
          int(f.tool_false_positive)) for f in findings])
    conn.commit()


def _phase(conn, gid, phase, progress):
    conn.execute("UPDATE eval_groups SET phase = ?, progress = ? WHERE id = ?", (phase, progress, gid))
    conn.commit()


def start_group(conn: sqlite3.Connection, spec: Spec, user: str) -> int:
    """Check everything that can be checked without the network, then record a running group."""
    if conn.execute("SELECT 1 FROM eval_groups WHERE state = 'running'").fetchone():
        raise RunRefused("an evaluation run is already in progress")
    try:
        s = groundtruth.check_frozen(conn, spec.gt_set, spec.gt_csv, spec.gt_sha256)
    except groundtruth.GroundTruthError as exc:
        raise RunRefused(str(exc)) from None
    cur = conn.execute("INSERT INTO eval_groups (spec, set_id, state, started_at, started_by, config, gt_sha256, runner_pid)"
                       " VALUES (?, ?, 'running', ?, ?, ?, ?, ?)",
                       (spec.id, s["id"], store.now(), user, json.dumps(spec.config(), sort_keys=True), s["sha256"],
                        os.getpid()))
    conn.commit()
    return cur.lastrowid


def run_group(conn: sqlite3.Connection, group_id: int, spec: Spec, zap, client, kb_db, *,
              resolver=scanguard.resolve, fetch=pinned_fetch, tls=None, sleep: Callable = time.sleep,
              clock: Callable = time.monotonic, poll_s: float = 10.0) -> None:
    """Run a group to the end; it always finishes 'done' or 'failed' with the reason."""
    g = conn.execute("SELECT * FROM eval_groups WHERE id = ?", (group_id,)).fetchone()
    items = groundtruth.items_of(conn, g["set_id"])

    def say(msg: str) -> None:
        store.log(conn, group_id, msg)

    restore = None
    kbc = None
    try:
        origin, pinned = scanguard.check_target(spec.origin, resolver)
        target = Target(origin, pinned, lambda: scanguard.recheck(origin, pinned, resolver))
        say(f"target {origin} pinned to {', '.join(sorted(pinned))}; {len(items)} frozen items, sha256 {g['gt_sha256'][:16]}…")

        # ---- ZAP ----
        _phase(conn, group_id, "ZAP: seeding", 2)
        zv = zap.version()
        conn.execute("UPDATE eval_groups SET zap_version = ? WHERE id = ?", (zv, group_id))
        zap.new_session()
        zap.limit_load(spec.zap["threads_per_host"], spec.zap["delay_ms"])
        restore = zap.injection_options()
        zap.set_injection_options(restore[0] | spec.zap["injectable_add"], spec.zap["headers_all_requests"])
        say(f"ZAP {zv}: injectable {restore[0]} -> {restore[0] | spec.zap['injectable_add']}, headers on all requests "
            f"{spec.zap['headers_all_requests']} (restored afterwards), {spec.zap['threads_per_host']} threads per host")
        ctx = f"eval-{group_id}"
        ctx_id = zap.new_context(ctx, origin, SAFE_EXCLUDES)
        for n, it in enumerate(items, 1):
            if n % 25 == 1:
                target.recheck()
            zap.send_request(raw_request(it, origin))
        say(f"sent {len(items)} seed requests through ZAP")
        _phase(conn, group_id, "ZAP: passive", 5)
        for _ in range(120):
            if zap.passive_remaining() == 0:
                break
            sleep(poll_s / 2)
        target.recheck()
        sid = zap.start_active(origin, None, ctx_id)
        began = clock()
        say("ZAP active scan started (default policy)")
        while True:
            pct = zap.active_status(sid)
            _phase(conn, group_id, "ZAP: active scan", 5 + pct * 55 // 100)
            if pct >= 100:
                break
            if clock() - began > spec.zap["max_active_s"]:
                zap.stop_active(sid)
                say(f"ZAP active scan hit its time limit ({spec.zap['max_active_s']} s) and was stopped")
                break
            target.recheck()
            sleep(poll_s)
        say(f"ZAP active scan finished after {int(clock() - began)} s")
        raw: list[dict] = []
        while len(raw) < MAX_ALERTS:
            page = zap.alerts(origin, len(raw), ALERT_PAGE)
            raw.extend(page)
            if len(page) < ALERT_PAGE:
                break
        raw = [a for a in raw if scanguard.in_scope(str(a.get("url", "")), origin)]
        zfind, fetched = [], 0
        for a in raw:
            f = from_zap_alert(a)
            if match.gt_category(vars(f) | {"cwe": f.cwe}) is not None and a.get("messageId") and fetched < MAX_MESSAGES:
                try:
                    f = from_zap_alert(a, zap.message(str(a["messageId"])))
                    fetched += 1
                except Exception:  # noqa: BLE001 - evidence is best effort
                    pass
            zfind.append(f)
        say(f"read {len(raw)} ZAP alerts in scope; HTTP messages fetched for {fetched} scored findings")
        zap.set_injection_options(*restore)
        restore = None

        # ---- built-in checks ----
        _phase(conn, group_id, "Built-in checks", 62)
        target.recheck()
        beng = BuiltinEngine(fetch=fetch, tls=tls or tls_probe, max_requests=spec.builtin["max_requests"], max_pages=len(items) + 1)
        bh = beng.start(target, scancats.plan("quick"), [seed_url(it, origin) for it in items])
        while beng.progress(bh) < 100 and not bh.done:
            pass
        for line in bh.drain():
            say(f"built-in: {line}")
        bfind = beng.results(bh)
        _save_findings(conn, group_id, zfind + bfind)
        say(f"stored {len(zfind)} ZAP and {len(bfind)} built-in findings")

        # ---- AI pipeline ----
        rows = conn.execute("SELECT * FROM eval_findings WHERE group_id = ? ORDER BY id", (group_id,)).fetchall()
        reps = match.representatives(rows)
        kbc = kb.connect(kb_db)
        revision, excluded = kb.content_revision(kbc), kb.tags_label(kb.DEFAULT_EXCLUDE_TAGS)
        digest = client.model_digest(spec.ai["model"]) or ""
        conn.execute("UPDATE eval_groups SET model = ?, model_digest = ?, prompt_version = ?, kb_revision = ? WHERE id = ?",
                     (spec.ai["model"], digest, analysis.PROMPT_VERSION, revision, group_id))
        conn.commit()
        if analysis.PROMPT_VERSION != spec.ai["prompt_version"]:
            raise RunRefused(f"prompt is {analysis.PROMPT_VERSION}, the spec registered {spec.ai['prompt_version']}")
        say(f"AI pipeline: {len(reps)} distinct scored locations, model {spec.ai['model']}, prompt {analysis.PROMPT_VERSION}, "
            f"knowledge {revision[:16]}…")
        levels: dict[str, str] = {}
        for n, (key, r) in enumerate(sorted(reps.items()), 1):
            _phase(conn, group_id, f"AI analysis {n}/{len(reps)}", 64 + 34 * n // max(1, len(reps)))
            f = findingtriage.to_finding(r).model_copy(update={"id": f"eval-{r['id']}"})
            hits = kb.retrieve_for_finding(kbc, f, spec.ai["k"], exclude_tags=kb.DEFAULT_EXCLUDE_TAGS)
            res = None
            for attempt in range(3):
                try:
                    res = analysis.analyse_one(client, spec.ai["model"], f, hits,
                                               category_mode=findingtriage.category_mode(r["category"]),
                                               reported_by=findingtriage.reported_by(r), temperature=spec.ai["temperature"],
                                               seed=spec.ai["seed"], num_ctx=spec.ai["num_ctx"])
                    break
                except OSError as exc:      # the model server dropped a connection: wait and try again
                    if attempt == 2:
                        raise
                    say(f"model call failed ({exc}); retrying")
                    sleep(30)
            conn.execute(
                "INSERT INTO eval_analyses (group_id, finding_id, match_key, model, prompt_version, kb_revision, excluded_tags,"
                " retrieved, valid, output_json, checker_json, ai_level, flags, latency_s, raw, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (group_id, r["id"], key, spec.ai["model"], analysis.PROMPT_VERSION, revision, excluded,
                 json.dumps(res["retrieved"]), res["valid"], json.dumps(res["output"]) if res["output"] else None,
                 json.dumps(res["checker"]) if res["checker"] else None, res["classification"], json.dumps(res["flags"]),
                 res["latency_s"], res["raw"], store.now()))
            conn.commit()
            levels[key] = res["classification"]
        say(f"AI classes: {dict(Counter(levels.values()))}")

        # ---- outcomes ----
        _phase(conn, group_id, "Scoring", 99)
        scored = set(spec.categories)
        zap_rows = [r for r in rows if r["engine"] == "zap"]
        ai_rows, removed = match.ai_filter(rows, levels)
        for system, frows, extra in (("zap", zap_rows, {}), ("framework", rows, {}),
                                     ("framework_ai", ai_rows, {"removed_by_ai": removed, "ai_levels": dict(Counter(levels.values())),
                                                                "analysed": len(levels)})):
            sc = match.score(items, frows, scored)
            summary = {"findings_in": sc.findings_in, "unmatched_fp": sc.unmatched_fp, "unscored": dict(sc.unscored), **extra}
            t = store.now()
            cur = conn.execute("INSERT INTO eval_runs (group_id, set_id, system, config, started_at, finished_at, summary)"
                               " VALUES (?, ?, ?, ?, ?, ?, ?)",
                               (group_id, g["set_id"], system, g["config"], g["started_at"], t, json.dumps(summary)))
            conn.executemany("INSERT INTO eval_results (run_id, gt_item_id, category, outcome, matched_finding_id, note)"
                             " VALUES (?, ?, ?, ?, ?, ?)",
                             [(cur.lastrowid, o.gt_item_id, o.category, o.outcome, o.matched_finding_id, o.note)
                              for o in sc.outcomes])
            conn.commit()
            c = Counter(o.outcome for o in sc.outcomes)
            say(f"{system}: TP {c['TP']}, FP {c['FP']}, TN {c['TN']}, FN {c['FN']} ({sc.unmatched_fp} unmatched FP; "
                f"{sum(sc.unscored.values())} unscored findings)")
        conn.execute("UPDATE eval_groups SET state='done', finished_at=?, phase='', progress=100 WHERE id = ?",
                     (store.now(), group_id))
        conn.commit()
        say("run done")
    except Exception as exc:  # noqa: BLE001 - a run always ends in a recorded state
        conn.execute("UPDATE eval_groups SET state='failed', error=?, finished_at=?, phase='' WHERE id = ?",
                     (f"{type(exc).__name__}: {str(exc)[:500]}", store.now(), group_id))
        conn.commit()
        say(f"failed: {type(exc).__name__}: {exc}")
    finally:
        if restore is not None:
            try:
                zap.set_injection_options(*restore)
            except Exception as exc:  # noqa: BLE001
                say(f"could not restore ZAP injection options: {exc}")
        if kbc is not None:
            kbc.close()


def results_for(conn: sqlite3.Connection, group_id: int) -> dict:
    """Stored runs of a group with their raw outcomes, for pages and reports."""
    out = {}
    for r in conn.execute("SELECT * FROM eval_runs WHERE group_id = ? ORDER BY id", (group_id,)):
        out[r["system"]] = {"run": r, "summary": json.loads(r["summary"]),
                            "outcomes": conn.execute("SELECT * FROM eval_results WHERE run_id = ? ORDER BY id",
                                                     (r["id"],)).fetchall()}
    return out
