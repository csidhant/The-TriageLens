"""AI-Assisted profile: after a Quick scan, the local model proposes follow-up categories.

The model sees only the Quick scan's finding names, categories and URL paths (no request or response
bodies) and the list of categories that have automated checks. It returns at most five proposals, each
a category key and a one-sentence reason. Nothing runs automatically: every proposal is stored as
"pending" and becomes a Specific scan only when an administrator approves it on the scan page.

This prompt is separate from the frozen study prompt (prompts.py v1.0) and is versioned on its own.
Its output is labelled "AI suggestion, not verified" and never changes a finding.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlsplit

from triage import scancats

PROMPT_VERSION = "advisor-1.0"
MAX_PROPOSALS = 5
MAX_INPUT_FINDINGS = 40

SYSTEM = (
    "You help plan a web application security test of an authorised lab target. You are given the results "
    "of a quick, non-intrusive scan and a list of test categories. Choose up to five categories that are worth "
    "running next, based only on the given results. Do not invent results. Answer with JSON only, in the form "
    '{"proposals": [{"category": "<key from the list>", "reason": "<one sentence citing the results>"}]}. '
    'If nothing is worth running, answer {"proposals": []}.'
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_proposals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, category TEXT NOT NULL, reason TEXT NOT NULL,
  model TEXT NOT NULL, prompt_version TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected')),
  decided_by TEXT, decided_at TEXT, child_job_id INTEGER, created_at TEXT NOT NULL, UNIQUE (job_id, category)
)"""


def candidates() -> dict[str, scancats.Category]:
    """Categories a follow-up Specific scan can add something to: those with active ZAP rules."""
    return {k: c for k, c in scancats.load().items() if c.zap_active}


def build_prompt(findings: list[dict], origin: str) -> str:
    seen, lines = set(), []
    for f in findings:
        key = (f["category"], f["name"], urlsplit(f["url"]).path)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"- [{f['severity']}] {f['name']} (category {f['category']}) at {urlsplit(f['url']).path or '/'}"
                     + (f" parameter {f['param']}" if f.get("param") else ""))
        if len(lines) >= MAX_INPUT_FINDINGS:
            break
    cats = "\n".join(f"- {k}: {c.title} (CWE {', '.join(map(str, c.cwe))})" for k, c in candidates().items())
    return (f"Target: {origin}\n\nQuick scan results ({len(lines)} distinct):\n" + ("\n".join(lines) or "- none")
            + f"\n\nCategories you may choose from:\n{cats}\n")


_THINK = re.compile(r"<think>.*?</think>", re.S)


def parse(text: str) -> list[tuple[str, str]]:
    """Validated (category, reason) pairs; anything malformed or unknown is dropped."""
    text = _THINK.sub("", text or "")
    a, b = text.find("{"), text.rfind("}")
    if a < 0 or b <= a:
        return []
    try:
        data = json.loads(text[a:b + 1])
    except json.JSONDecodeError:
        return []
    items = data.get("proposals") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return []
    allowed, out, seen = candidates(), [], set()
    for it in items:
        if not isinstance(it, dict):
            continue
        cat, reason = str(it.get("category", "")).strip(), " ".join(str(it.get("reason", "")).split())[:300]
        if cat in allowed and cat not in seen and reason:
            seen.add(cat)
            out.append((cat, reason))
        if len(out) >= MAX_PROPOSALS:
            break
    return out


def propose(conn: sqlite3.Connection, job_id: int, origin: str, findings: list[dict], client=None,
            model: str | None = None) -> tuple[int, str]:
    """Ask the model and store its proposals. Returns (number stored, model name)."""
    if client is None:
        from triage import llm
        client = llm.make_client()
    model = model or os.environ.get("TRIAGE_MODEL", "qwen3.5-9b")
    res = client.chat(model, SYSTEM, build_prompt(findings, origin), temperature=0.0, json_mode=False)
    pairs = parse(res.content)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for cat, reason in pairs:
        conn.execute("INSERT OR IGNORE INTO scan_proposals (job_id, category, reason, model, prompt_version, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?)", (job_id, cat, reason, model, PROMPT_VERSION, now))
    conn.commit()
    return len(pairs), model


def for_job(conn: sqlite3.Connection, job_id: int) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM scan_proposals WHERE job_id = ? ORDER BY id", (job_id,)).fetchall()


def get(conn: sqlite3.Connection, pid: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM scan_proposals WHERE id = ?", (pid,)).fetchone()


def decide(conn: sqlite3.Connection, pid: int, admin: str, approve: bool, child_job_id: int | None = None) -> None:
    conn.execute("UPDATE scan_proposals SET status = ?, decided_by = ?, decided_at = ?, child_job_id = ? WHERE id = ? AND status = 'pending'",
                 ("approved" if approve else "rejected", admin, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  child_job_id, pid))
    conn.commit()
