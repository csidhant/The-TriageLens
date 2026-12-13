"""Security standards (OWASP Top 10, API Top 10, CWE Top 25, PCI DSS, NIST SP 800-53, ASVS, ISO 27001, WSTG)
mapped onto the scan categories, for standard-based scan profiles and compliance reports.

`standards.yaml` holds the mapping. A standard profile (`standard:<id>`) runs every automated category that
one of the standard's items lists. `coverage(standard, plan, findings)` groups a finished scan's findings by
item and gives each item one of these states, worded so a report can never claim compliance:

  issues found          at least one finding in the item's categories
  no issues found       the item's categories were tested and produced no findings (not proof of absence)
  not tested            the item has categories, but this scan's profile did not run their checks
  manual testing        no automated category exists for the item (none mapped, or only assisted-manual ones
                        without any check, such as access control between users)
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from triage import scancats

STANDARDS_FILE = Path(__file__).with_name("standards.yaml")
STATES = ("issues found", "no issues found", "not tested", "manual testing")
DISCLAIMER = ("This is a mapping of automated scan results onto the standard, made by TriageLens. It is not a "
              "certification, an audit or proof of compliance: a scan can show problems, not their absence, and "
              "items marked manual testing were not checked at all.")


class StandardError(ValueError):
    pass


@dataclass(frozen=True)
class Item:
    id: str
    title: str
    categories: tuple[str, ...]


@dataclass(frozen=True)
class Standard:
    key: str
    title: str
    version: str
    source: str
    note: str
    items: tuple[Item, ...]

    @property
    def label(self) -> str:
        return f"{self.title} {self.version}"

    def categories(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(c for i in self.items for c in i.categories))

    def runnable_categories(self) -> tuple[str, ...]:
        cats = scancats.load()
        return tuple(c for c in self.categories() if cats[c].runnable)


def _derive(how: str, item_id: str, cats: dict) -> tuple[str, ...]:
    if how == "top10":
        return tuple(k for k, c in cats.items() if item_id in c.top10)
    if how == "wstg":
        return tuple(k for k, c in cats.items() if any(w.split("-")[1] == item_id for w in c.wstg))
    raise StandardError(f"unknown derive {how!r}")


def parse(text: str) -> dict[str, Standard]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("standards"), dict):
        raise StandardError("expected version: 1 and a standards mapping")
    cats = scancats.load()
    out = {}
    for key, s in data["standards"].items():
        if not isinstance(s, dict) or not isinstance(s.get("items"), list) or not s["items"]:
            raise StandardError(f"standard {key!r}: items missing")
        how = s.get("derive")
        items = []
        for it in s["items"]:
            if how:
                if "categories" in it:
                    raise StandardError(f"{key} {it.get('id')}: a derived item takes no categories")
                cs = _derive(how, str(it["id"]), cats)
            else:
                cs = tuple(it.get("categories") or ())
            unknown = [c for c in cs if c not in cats]
            if unknown:
                raise StandardError(f"{key} {it.get('id')}: unknown categories {unknown}")
            items.append(Item(str(it["id"]), str(it["title"]), cs))
        if len({i.id for i in items}) != len(items):
            raise StandardError(f"standard {key!r}: duplicate item ids")
        out[key] = Standard(key, str(s["title"]), str(s["version"]), str(s.get("source", "")), str(s.get("note", "")),
                            tuple(items))
    return out


@lru_cache(maxsize=1)
def load() -> dict[str, Standard]:
    return parse(STANDARDS_FILE.read_text(encoding="utf-8"))


def get(key: str) -> Standard:
    s = load().get(key)
    if s is None:
        raise StandardError("unknown standard")
    return s


def tested_categories(plan: "scancats.Plan") -> set[str]:
    """Categories the plan really tested. A category with attack (active) rules counts only if those ran: its
    passive rules alone would make "no issues found" claim more than the scan did. Otherwise one passive rule
    or built-in check of the category is enough."""
    out = set()
    for k, c in scancats.load().items():
        act = plan.active_rules is None and bool(c.zap_active) or bool(set(c.zap_active) & set(plan.active_rules or ()))
        pas = plan.passive_rules is None and bool(c.zap_passive) or bool(set(c.zap_passive) & set(plan.passive_rules or ()))
        blt = bool(set(c.builtin) & set(plan.builtin))
        if act if c.zap_active else (pas or blt):
            out.add(k)
    return out


def coverage(std: Standard, profile: str, findings: list[dict]) -> list[dict]:
    """One row per item: state, findings in its categories (by severity), the categories behind it.

    `findings` are rows with at least 'category', 'severity' and 'name'."""
    try:
        tested = tested_categories(scancats.plan(profile))
    except ValueError:
        tested = set()          # a legacy profile: say "not tested" rather than guess
    cats = scancats.load()
    by_cat: dict[str, list[dict]] = {}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
    rows = []
    for it in std.items:
        hits = [f for c in it.categories for f in by_cat.get(c, [])]
        ran = [c for c in it.categories if c in tested]
        automated = [c for c in it.categories if cats[c].runnable]
        if hits:
            state = "issues found"
        elif not automated:
            state = "manual testing"          # no category, or only categories without an automated check
        elif ran:
            state = "no issues found"
        else:
            state = "not tested"
        sev = Counter(f["severity"] for f in hits)
        rows.append({"id": it.id, "title": it.title, "state": state, "categories": list(it.categories),
                     "tested": ran, "findings": len(hits), "severity": dict(sev),
                     "names": sorted({f["name"] for f in hits})[:12]})
    return rows


def summary(rows: list[dict]) -> dict[str, int]:
    c = Counter(r["state"] for r in rows)
    return {s: c[s] for s in STATES}
