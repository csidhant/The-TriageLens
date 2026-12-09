"""Ground-truth sets: build, load and freeze (plan p. 23, "Ground-truth targets").

A set is a CSV of locations, one row per item:

    item_key, category, cwe, url, method, parameter, location, inputs, is_vulnerable

`url` is the path of the endpoint, `parameter` the input under test, `location` where it travels (getparam,
formparam, header, cookie) and `inputs` the full request inputs as JSON (the benign default values the
target's authors publish, used to send one normal request per item). `is_vulnerable` is true or false;
false items are the known-safe locations that make true negatives possible.

The labels come from the target's authors, not from this project: the OWASP Benchmark ships
expectedresults-1.2.csv, written for scoring scanners. Building a subset only selects rows from it.
Freezing stores the file's sha256 and every item; the tables refuse later changes (store.py triggers),
and a run refuses a CSV whose hash no longer matches.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
import sqlite3
import xml.etree.ElementTree as ET  # noqa: S405 - parses the Benchmark's own file from the pinned image
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from triage.evalv2 import store

FIELDS = ["item_key", "category", "cwe", "url", "method", "parameter", "location", "inputs", "is_vulnerable"]
BENCHMARK_CATEGORIES = ("sqli", "xss", "cmdi", "pathtraver", "securecookie")
LOCATIONS = ("getparam", "formparam", "header", "cookie")


class GroundTruthError(ValueError):
    pass


@dataclass(frozen=True)
class Item:
    item_key: str
    category: str
    cwe: int | None
    url: str
    method: str
    parameter: str
    location: str
    inputs: tuple[tuple[str, str, str], ...]     # (location, name, value)
    is_vulnerable: bool


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---- building a Benchmark subset ------------------------------------------------------------------


def benchmark_cases(expected_csv: str | Path, crawler_xml: str | Path) -> list[Item]:
    """Every Benchmark test case, joining OWASP's expected results with its crawler's request definitions."""
    expected: dict[str, tuple[str, bool, int]] = {}
    for row in csv.reader(Path(expected_csv).read_text(encoding="utf-8").splitlines()):
        if not row or row[0].startswith("#"):
            continue
        name, cat, real, cwe = (c.strip() for c in row[:4])
        if real not in ("true", "false"):
            raise GroundTruthError(f"{name}: real vulnerability must be true or false, not {real!r}")
        expected[name] = (cat, real == "true", int(cwe))
    root = ET.parse(crawler_xml).getroot()  # noqa: S314
    out = []
    for t in root.iter("benchmarkTest"):
        name = t.get("tcName", "")
        if name not in expected:
            raise GroundTruthError(f"{name} is in the crawler file but not in the expected results")
        inputs = tuple((c.tag, c.get("name", ""), c.get("value", "")) for c in t if c.tag in LOCATIONS)
        if not inputs:
            raise GroundTruthError(f"{name} has no request inputs")
        tested = (next((i for i in inputs if i[1] == name), None) or next((i for i in inputs if i[2] == name), None)
                  or inputs[0])
        method = "GET" if any(i[0] == "getparam" for i in inputs) else "POST"   # the Benchmark crawler's own rule
        cat, real, cwe = expected[name]
        out.append(Item(name, cat, cwe, urlsplit(t.get("URL", "")).path, method, tested[1], tested[0], inputs, real))
    if len(out) != len(expected):
        raise GroundTruthError(f"{len(expected)} expected results but {len(out)} crawler entries")
    return sorted(out, key=lambda i: i.item_key)


def stratified_subset(cases: list[Item], categories: tuple[str, ...], per_class: int, seed: int) -> list[Item]:
    """`per_class` vulnerable and `per_class` safe cases per category, drawn with a fixed seed."""
    picked = []
    for cat in categories:
        for vuln in (True, False):
            pool = sorted((c for c in cases if c.category == cat and c.is_vulnerable is vuln), key=lambda c: c.item_key)
            if len(pool) < per_class:
                raise GroundTruthError(f"{cat} has only {len(pool)} {'vulnerable' if vuln else 'safe'} cases")
            picked += random.Random(f"{seed}:{cat}:{int(vuln)}").sample(pool, per_class)
    return sorted(picked, key=lambda c: c.item_key)


def to_csv(items: list[Item], header: list[str]) -> str:
    buf = io.StringIO()
    for line in header:
        buf.write(f"# {line}\n")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(FIELDS)
    for i in items:
        w.writerow([i.item_key, i.category, "" if i.cwe is None else i.cwe, i.url, i.method, i.parameter, i.location,
                    json.dumps([list(x) for x in i.inputs], separators=(",", ":")), "true" if i.is_vulnerable else "false"])
    return buf.getvalue()


# ---- loading and freezing -------------------------------------------------------------------------


def load_csv(path: str | Path) -> tuple[list[Item], str]:
    """Items and the file's sha256. Rejects anything malformed rather than guessing."""
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    rows = list(csv.reader(line for line in text.splitlines() if line and not line.startswith("#")))
    if not rows or rows[0] != FIELDS:
        raise GroundTruthError(f"the header row must be: {','.join(FIELDS)}")
    items, seen = [], set()
    for n, r in enumerate(rows[1:], 2):
        if len(r) != len(FIELDS):
            raise GroundTruthError(f"row {n}: {len(r)} columns, expected {len(FIELDS)}")
        d = dict(zip(FIELDS, (c.strip() for c in r)))
        if d["item_key"] in seen:
            raise GroundTruthError(f"row {n}: duplicate item {d['item_key']}")
        seen.add(d["item_key"])
        if d["is_vulnerable"] not in ("true", "false"):
            raise GroundTruthError(f"row {n}: is_vulnerable must be true or false")
        if not d["url"].startswith("/") or not d["category"] or d["method"] not in ("GET", "POST"):
            raise GroundTruthError(f"row {n}: url must be a path, category set, method GET or POST")
        if d["location"] and d["location"] not in LOCATIONS:
            raise GroundTruthError(f"row {n}: location must be one of {LOCATIONS}")
        try:
            inputs = tuple(tuple(x) for x in json.loads(d["inputs"] or "[]"))
        except json.JSONDecodeError:
            raise GroundTruthError(f"row {n}: inputs is not JSON") from None
        if any(len(x) != 3 or x[0] not in LOCATIONS for x in inputs):
            raise GroundTruthError(f"row {n}: each input is [location, name, value]")
        items.append(Item(d["item_key"], d["category"], int(d["cwe"]) if d["cwe"] else None, d["url"], d["method"],
                          d["parameter"], d["location"], inputs, d["is_vulnerable"] == "true"))
    if not items:
        raise GroundTruthError("the file has no items")
    return items, hashlib.sha256(raw).hexdigest()


def freeze(conn: sqlite3.Connection, name: str, csv_path: str | Path, *, target: str, version: str, source: str,
           selection: str = "") -> int:
    """Store a set and its items once. Freezing the same file again is a no-op; a different file is refused."""
    items, digest = load_csv(csv_path)
    old = conn.execute("SELECT id, sha256 FROM gt_sets WHERE name = ?", (name,)).fetchone()
    if old:
        if old["sha256"] != digest:
            raise GroundTruthError(f"{name} is already frozen with sha256 {old['sha256'][:16]}…; this file is "
                                   f"{digest[:16]}…. A frozen set never changes: give the new one another name")
        return old["id"]
    with conn:
        cur = conn.execute("INSERT INTO gt_sets (name, target, version, source, sha256, frozen_at, item_count, selection)"
                           " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (name, target, version, source, digest, store.now(), len(items), selection))
        sid = cur.lastrowid
        conn.executemany("INSERT INTO gt_items (set_id, item_key, category, cwe, url, method, parameter, location, inputs,"
                         " is_vulnerable) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         [(sid, i.item_key, i.category, i.cwe, i.url, i.method, i.parameter, i.location,
                           json.dumps([list(x) for x in i.inputs]), int(i.is_vulnerable)) for i in items])
    return sid


def gt_set(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT * FROM gt_sets WHERE name = ?", (name,)).fetchone()


def items_of(conn: sqlite3.Connection, set_id: int) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM gt_items WHERE set_id = ? ORDER BY item_key", (set_id,)).fetchall()


def check_frozen(conn: sqlite3.Connection, name: str, csv_path: str | Path, expected_sha: str) -> sqlite3.Row:
    """The frozen set, after checking that the file, the database and the pre-registration agree on one hash."""
    s = gt_set(conn, name)
    if s is None:
        raise GroundTruthError(f"ground-truth set {name} is not frozen yet (triage gt-freeze)")
    on_disk = sha256_file(csv_path)
    if not (s["sha256"] == on_disk == expected_sha):
        raise GroundTruthError(f"hash mismatch for {name}: database {s['sha256'][:16]}…, file {on_disk[:16]}…, "
                               f"pre-registered {expected_sha[:16]}…; refusing to run")
    n = conn.execute("SELECT COUNT(*) FROM gt_items WHERE set_id = ?", (s["id"],)).fetchone()[0]
    if n != s["item_count"]:
        raise GroundTruthError(f"{name}: {n} items stored, {s['item_count']} frozen")
    return s
