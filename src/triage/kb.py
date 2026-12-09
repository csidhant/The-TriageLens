"""Vulnerability knowledge base (brief module 1).

A separate SQLite file (data/knowledge.db), so the frozen evaluation register
is never touched. Records come only from files you give it; nothing is
downloaded or scraped. Every record must say where it came from and under what
licence, and a record marked private or restricted is refused (for example, a
HackerOne report that is not public).

Record fields (JSON): id, title, category (one of categories.CATEGORIES),
source, source_url, license, summary are required. Optional: kind, cwe (list of
ints), owasp (list), affected_components, attack_pattern,
detection_indicators, remediation, references (list), attribution, source_tag.

Contamination guard: every record has a source_tag. Material written about a lab
target carries that target's tag (juice-shop, dvwa); everything else is
"general". Condition D excludes the lab tags by default, so the answers for the
test targets are never handed to the model. A "general" record that names a lab
target is refused, so a walkthrough cannot slip in under a general tag.

A record id may end in "#n" when a long document is split into chunks; the part
before "#" is the document id, and a search returns at most one chunk per document.

Do not put exploit payloads in records: describe how a weakness looks and how to
fix it, so the base can help a tester verify and remediate safely. Text that looks
like a payload (script tags, UNION SELECT, ../../, ENTITY declarations ...) is refused.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sqlite3
from collections.abc import Collection
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from triage import embed, migrate
from triage.categories import CATEGORIES, categorise
from triage.schema import Finding

DEFAULT_DB = "data/knowledge.db"
REQUIRED = ("id", "title", "category", "source", "source_url", "license", "summary")
TEXT_FIELDS = ("summary", "affected_components", "attack_pattern", "detection_indicators", "remediation")
MAX_FIELD = 4000
GENERAL_TAG = "general"
LAB_TAGS = ("juice-shop", "dvwa")
DEFAULT_EXCLUDE_TAGS = frozenset(LAB_TAGS)  # what condition D leaves out unless told otherwise
_SOURCE_DEFAULT_TAG = {"OWASP Juice Shop": "juice-shop", "DVWA": "dvwa"}
_TAG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
LAB_MENTIONS = {"juice-shop": re.compile(r"juice[\s_-]?shop", re.I),
                "dvwa": re.compile(r"\bdvwa\b|damn vulnerable web", re.I)}
PAYLOAD_RE = re.compile(
    r"<\s*script|javascript:(?!\s|$)|\bon(?:error|load|mouseover|focus)\s*=|\bunion\s+(?:all\s+)?select\b"
    r"|['\"]\s*or\s+['\"]?\d+['\"]?\s*=|\b(?:or|and)\s+\d+\s*=\s*\d+\b|\.\./\.\./|/etc/(?:passwd|shadow)|<!entity"
    r"|%2e%2e|%252e|\.\.%(?:2f|5c|25)|%c0%af|%c1%9c|%00|%0d%0a|\butl_(?:inaddr|http)\b|\bpg_sleep\b|\bbenchmark\s*\("
    r"|\bdbms_pipe\b|['\")]\s*--"
    r"|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d|\balert\s*\(|\bxp_cmdshell\b|\$\{jndi:"
    r"|%3c\s*script|\bdrop\s+table\b|file:///|\{\{\s*\d+\s*\*\s*\d+|['\"]\s*>\s*<\s*[a-z]",
    re.I)

SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_records (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
    source_url TEXT NOT NULL, license TEXT NOT NULL, kind TEXT, cwe TEXT, owasp TEXT,
    summary TEXT NOT NULL, affected_components TEXT, attack_pattern TEXT, detection_indicators TEXT,
    remediation TEXT, refs TEXT, attribution TEXT, imported_from TEXT, imported_at TEXT
);
CREATE TABLE IF NOT EXISTS kb_vectors (id TEXT PRIMARY KEY, vec TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rag_analyses (
    run_id TEXT NOT NULL, finding_id TEXT NOT NULL, model TEXT, prompt_version TEXT, embedder TEXT,
    retrieved TEXT, valid INTEGER NOT NULL, verdict TEXT, classification TEXT, output_json TEXT,
    checker_json TEXT, flags TEXT, latency_s REAL, created_at TEXT, PRIMARY KEY (run_id, finding_id)
);
"""
# kb_records.source_tag and rag_analyses.excluded_tags are added by migration step 2.


class KBError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    migrate.migrate(conn, MIGRATIONS)
    return conn


MIGRATIONS = migrate.load("knowledge")      # src/triage/migrations/knowledge/NNNN_*.sql (Module 10)


def default_tag(source: str) -> str:
    return _SOURCE_DEFAULT_TAG.get(source, GENERAL_TAG)


def parse_tags(text: str | None) -> frozenset[str]:
    """'juice-shop,dvwa' -> {'juice-shop', 'dvwa'}; '' or 'none' -> nothing excluded."""
    if text is None:
        return DEFAULT_EXCLUDE_TAGS
    tags = {t.strip().lower() for t in str(text).split(",") if t.strip()}
    if tags <= {"none"}:
        return frozenset()
    bad = [t for t in tags if not _TAG_RE.fullmatch(t)]
    if bad:
        raise KBError(f"not a valid tag: {', '.join(sorted(bad))}")
    return frozenset(tags)


def tags_label(tags: Collection[str]) -> str:
    return "+".join(sorted(tags)) or "none"


def lab_mentions(text: str) -> list[str]:
    return [tag for tag, rx in LAB_MENTIONS.items() if rx.search(text or "")]


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return any(r[1] == column for r in conn.execute(f"PRAGMA table_info({table})"))


# ---- import ---------------------------------------------------------------------


def validate_record(r: dict) -> dict:
    if not isinstance(r, dict):
        raise KBError("a record must be an object")
    missing = [k for k in REQUIRED if not str(r.get(k, "")).strip()]
    if missing:
        raise KBError(f"record {r.get('id', '?')!r} is missing: {', '.join(missing)}")
    if r.get("private") or r.get("restricted"):
        raise KBError(f"record {r['id']!r} is marked private or restricted and is not imported")
    if not str(r["source_url"]).lower().startswith(("http://", "https://")):
        raise KBError(f"record {r['id']!r}: source_url must be an http(s) address")
    cat = r["category"]
    if cat not in CATEGORIES:
        raise KBError(f"record {r['id']!r}: category {cat!r} is not one of the known categories")
    out = {k: str(r.get(k, "")).strip()[:MAX_FIELD] for k in
           ("id", "title", "category", "source", "source_url", "license", "kind", "attribution", *TEXT_FIELDS)}
    for k in ("cwe", "owasp", "references"):
        v = r.get(k) or []
        if isinstance(v, (str, int)):
            v = [v]
        out[k] = [str(x).strip()[:300] for x in v][:30]
    tag = str(r.get("source_tag") or r.get("target_tag") or default_tag(out["source"])).strip().lower()
    if not _TAG_RE.fullmatch(tag):
        raise KBError(f"record {r['id']!r}: source_tag {tag!r} must be lower-case letters, digits and dashes")
    out["source_tag"] = tag
    body = " ".join([out["title"], *(out[k] for k in TEXT_FIELDS)])
    named = [t for t in lab_mentions(body) if t != tag]
    if tag not in LAB_TAGS and named:
        raise KBError(f"record {r['id']!r} names a lab target ({', '.join(named)}) but is tagged {tag!r}; "
                      "tag it with that target so condition D can exclude it")
    payload = PAYLOAD_RE.search(body)
    if payload:
        raise KBError(f"record {r['id']!r} contains text that looks like an exploit payload ({payload.group(0)!r}); "
                      "describe the weakness instead")
    return out


def read_records(path: str | Path) -> list[dict]:
    p = Path(path)
    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        return data["records"] if isinstance(data, dict) else data
    if p.suffix.lower() == ".csv":
        with p.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        for r in rows:
            for k in ("cwe", "owasp", "references"):
                if r.get(k):
                    r[k] = [x.strip() for x in r[k].split(";") if x.strip()]
        return rows
    raise KBError("use a .json or .csv file")


def frozen(conn: sqlite3.Connection) -> dict | None:
    """The freeze record ({snapshot, frozen_at, note, records}) or None when the knowledge base may change."""
    row = conn.execute("SELECT value FROM kb_meta WHERE key = 'frozen'").fetchone()
    return json.loads(row[0]) if row else None


def _freeze_log(conn: sqlite3.Connection, event: dict) -> None:
    row = conn.execute("SELECT value FROM kb_meta WHERE key = 'freeze_log'").fetchone()
    log = json.loads(row[0]) if row else []
    log.append(event)
    conn.execute("INSERT OR REPLACE INTO kb_meta (key, value) VALUES ('freeze_log', ?)", (json.dumps(log),))


def freeze(conn: sqlite3.Connection, note: str = "") -> dict:
    """Freeze the current snapshot (Phase 4 gate). Imports are refused until unfreeze() is called with a reason."""
    if frozen(conn):
        raise KBError("the knowledge base is already frozen")
    n = conn.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    if not n:
        raise KBError("nothing to freeze: the knowledge base is empty")
    rec = {"snapshot": content_revision(conn), "frozen_at": _now(), "note": note.strip()[:500], "records": n}
    conn.execute("INSERT OR REPLACE INTO kb_meta (key, value) VALUES ('frozen', ?)", (json.dumps(rec),))
    _freeze_log(conn, {"event": "freeze", **rec})
    conn.commit()
    return rec


def unfreeze(conn: sqlite3.Connection, reason: str) -> None:
    if not reason.strip():
        raise KBError("say why the frozen knowledge base is being reopened; the reason is logged")
    rec = frozen(conn)
    if rec is None:
        raise KBError("the knowledge base is not frozen")
    conn.execute("DELETE FROM kb_meta WHERE key = 'frozen'")
    _freeze_log(conn, {"event": "unfreeze", "snapshot": rec["snapshot"], "at": _now(), "reason": reason.strip()[:500]})
    conn.commit()


def import_records(conn: sqlite3.Connection, records: list[dict], source_file: str = "",
                   replace_source: bool = False) -> tuple[int, list[str]]:
    """Insert or replace valid records; optionally sync one source file. Vectors are cleared."""
    if frozen(conn):
        raise KBError("the knowledge base is frozen (snapshot recorded for the experiment); "
                      "`triage kb-freeze --unfreeze REASON` first if it really must change")
    n, errors = 0, []
    validated = []
    for r in records:
        try:
            validated.append(validate_record(r))
        except KBError as exc:
            errors.append(str(exc))
    if replace_source and (errors or not validated):
        if not errors:
            errors.append("source replacement requires at least one valid record")
        return 0, errors
    if replace_source:
        new_ids = {r["id"] for r in validated}
        old_ids = [r[0] for r in conn.execute(
            "SELECT id FROM kb_records WHERE imported_from = ?", (source_file,))]
        for old_id in old_ids:
            if old_id not in new_ids:
                conn.execute("DELETE FROM kb_records WHERE id = ? AND imported_from = ?", (old_id, source_file))
                conn.execute("DELETE FROM kb_vectors WHERE id = ?", (old_id,))
    for v in validated:
        conn.execute(
            "INSERT OR REPLACE INTO kb_records (id, title, category, source, source_url, license, kind, cwe, owasp, summary,"
            " affected_components, attack_pattern, detection_indicators, remediation, refs, attribution, imported_from,"
            " imported_at, source_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (v["id"], v["title"], v["category"], v["source"], v["source_url"], v["license"], v["kind"],
             json.dumps(v["cwe"]), json.dumps(v["owasp"]), v["summary"], v["affected_components"], v["attack_pattern"],
             v["detection_indicators"], v["remediation"], json.dumps(v["references"]), v["attribution"], source_file, _now(),
             v["source_tag"]))
        n += 1
    conn.execute("DELETE FROM kb_vectors")
    conn.commit()
    return n, errors


def import_file(conn: sqlite3.Connection, path: str | Path, replace_source: bool = False) -> tuple[int, list[str]]:
    return import_records(conn, read_records(path), str(path), replace_source=replace_source)


# ---- records -----------------------------------------------------------------------


@dataclass
class Record:
    id: str
    title: str
    category: str
    source: str
    source_url: str
    license: str
    kind: str
    cwe: list
    owasp: list
    summary: str
    affected_components: str
    attack_pattern: str
    detection_indicators: str
    remediation: str
    references: list
    attribution: str
    source_tag: str = GENERAL_TAG

    @property
    def doc_id(self) -> str:
        return self.id.split("#", 1)[0]

    def text(self) -> str:
        return " ".join([self.title, self.category, " ".join(f"CWE-{c}" for c in self.cwe), self.summary,
                         self.affected_components, self.attack_pattern, self.detection_indicators, self.remediation])


def _record(row: sqlite3.Row) -> Record:
    # A read-only view of a database from before migration step 2 has no source_tag column: derive it.
    tag = row["source_tag"] if "source_tag" in row.keys() and row["source_tag"] else default_tag(row["source"])
    return Record(row["id"], row["title"], row["category"], row["source"], row["source_url"], row["license"],
                  row["kind"] or "", json.loads(row["cwe"] or "[]"), json.loads(row["owasp"] or "[]"), row["summary"],
                  row["affected_components"] or "", row["attack_pattern"] or "", row["detection_indicators"] or "",
                  row["remediation"] or "", json.loads(row["refs"] or "[]"), row["attribution"] or "", tag)


def records(conn: sqlite3.Connection) -> list[Record]:
    return [_record(r) for r in conn.execute("SELECT * FROM kb_records ORDER BY id")]


def content_revision(conn: sqlite3.Connection) -> str:
    """The knowledge-base snapshot hash: sha256 over every record (ids, texts, tags). Freeze this value."""
    payload = json.dumps([asdict(r) for r in records(conn)], ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def stats(conn: sqlite3.Connection) -> dict:
    by_src = {r[0]: r[1] for r in conn.execute("SELECT source, COUNT(*) FROM kb_records GROUP BY source ORDER BY 2 DESC")}
    by_cat = {r[0]: r[1] for r in conn.execute("SELECT category, COUNT(*) FROM kb_records GROUP BY category ORDER BY 2 DESC")}
    n = conn.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    nv = conn.execute("SELECT COUNT(*) FROM kb_vectors").fetchone()[0]
    emb = conn.execute("SELECT value FROM kb_meta WHERE key = 'embedder'").fetchone()
    by_tag: dict[str, int] = {}
    recs = records(conn)
    for r in recs:
        by_tag[r.source_tag] = by_tag.get(r.source_tag, 0) + 1
    docs = len({r.doc_id for r in recs})
    fz = frozen(conn)
    return {"records": n, "documents": docs, "vectors": nv, "embedder": emb[0] if emb else None,
            "snapshot": content_revision(conn), "frozen": fz, "by_source": by_src, "by_category": by_cat,
            "by_tag": dict(sorted(by_tag.items(), key=lambda kv: -kv[1])),
            "analyses": conn.execute("SELECT COUNT(*) FROM rag_analyses").fetchone()[0]}


# ---- embeddings and search -------------------------------------------------------------


def build_index(conn: sqlite3.Connection, embedder) -> int:
    recs = records(conn)
    revision = content_revision(conn)
    embedder.fit([r.text() for r in recs])
    conn.execute("DELETE FROM kb_vectors")
    for r in recs:
        conn.execute("INSERT INTO kb_vectors (id, vec) VALUES (?, ?)", (r.id, json.dumps(embedder.embed(r.text()))))
    conn.execute("INSERT OR REPLACE INTO kb_meta (key, value) VALUES ('embedder', ?)", (embedder.name,))
    conn.execute("INSERT OR REPLACE INTO kb_meta (key, value) VALUES ('embedder_state', ?)", (embedder.state(),))
    conn.execute("INSERT OR REPLACE INTO kb_meta (key, value) VALUES ('content_revision', ?)", (revision,))
    conn.commit()
    return len(recs)


def load_embedder(conn: sqlite3.Connection):
    name = conn.execute("SELECT value FROM kb_meta WHERE key = 'embedder'").fetchone()
    state = conn.execute("SELECT value FROM kb_meta WHERE key = 'embedder_state'").fetchone()
    indexed_revision = conn.execute("SELECT value FROM kb_meta WHERE key = 'content_revision'").fetchone()
    if not name or not state or not indexed_revision:
        raise KBError("the knowledge base has no index yet: run `triage kb-build`")
    record_count = conn.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    vector_count = conn.execute("SELECT COUNT(*) FROM kb_vectors").fetchone()[0]
    if indexed_revision[0] != content_revision(conn) or record_count != vector_count:
        raise KBError("the knowledge index is stale or incomplete: run `triage kb-build`")
    return embed.from_name(name[0], state[0])


@dataclass
class Hit:
    record: Record
    score: float
    why: str


def search(conn: sqlite3.Connection, query: str, k: int = 3, *, category: str | None = None,
           cwe: int | None = None, min_score: float = 0.10,
           exclude_tags: Collection[str] = ()) -> list[Hit]:
    """Top k records for a query, at most one chunk per document; records whose tag is excluded never appear."""
    embedder = load_embedder(conn)
    q = embedder.embed(query)
    by_id = {r.id: r for r in records(conn)}
    excluded = set(exclude_tags)
    hits = []
    for row in conn.execute("SELECT id, vec FROM kb_vectors"):
        rec = by_id.get(row["id"])
        if rec is None or rec.source_tag in excluded:
            continue
        vec = {int(a): b for a, b in json.loads(row["vec"]).items()}
        base = embed.cosine(q, vec)
        score, notes = base, [f"text similarity {base:.2f}"]
        if category and rec.category == category:
            score += 0.15
            notes.append("same category")
        if cwe is not None and str(cwe) in [str(c) for c in rec.cwe]:
            score += 0.20
            notes.append(f"CWE-{cwe}")
        if base >= min_score or len(notes) > 1:
            hits.append(Hit(rec, round(score, 3), ", ".join(notes)))
    hits.sort(key=lambda h: (-h.score, h.record.id))
    best, seen = [], set()
    for h in hits:
        if h.record.doc_id not in seen:
            seen.add(h.record.doc_id)
            best.append(h)
    return best[:k]


def query_for(f: Finding) -> str:
    """What to look up for a finding: its name, description, CWE and endpoint words, never its raw evidence."""
    path = f.url.split("?")[0].split("//", 1)[-1]
    bits = [f.name, f.description[:400], f"CWE-{f.cwe}" if f.cwe else "", categorise(f), f.parameter, path]
    return " ".join(b for b in bits if b)


def retrieve_for_finding(conn: sqlite3.Connection, f: Finding, k: int = 3,
                         exclude_tags: Collection[str] = DEFAULT_EXCLUDE_TAGS) -> list[Hit]:
    return search(conn, query_for(f), k, category=categorise(f), cwe=f.cwe, exclude_tags=exclude_tags)
