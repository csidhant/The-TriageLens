"""Scan categories and profiles (Module 3).

`categories.yaml` maps each category to its ZAP rule IDs, built-in checks, CWE, WSTG and OWASP
Top 10 IDs and a mode (automated, partial, assisted-manual). This module loads and checks it, and
turns a profile key into a plan: which engines run and which rules and checks they may use.

Profiles (the key is stored on the scan job):
  quick               spider, all passive rules, all built-in checks; no attack requests
  full                spider, AJAX spider, all passive rules, active scan (default policy), built-in checks
  specific:<cat>      one category: only its passive rules, active rules and built-in checks
  custom:<cat>,<cat>  several categories (2-8), same rule as specific
  ai                  quick, then the AI advisor proposes categories; each runs only after an admin approves
  standard:<std>      every automated category a security standard maps to (standards.yaml), for example
                      standard:owasp_top10_2025 or standard:pci_dss_4; the report groups findings by the standard

Older jobs may carry the profile keys of the first build (passive, active, module:*); they are shown in
history but cannot be started any more.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from triage.categories import MAPPING_DISCOURAGED

CATEGORIES_FILE = Path(__file__).with_name("categories.yaml")
MODES = ("automated", "partial", "assisted-manual")
BUILTIN_CHECKS = ("security_headers", "cookie_flags", "cors_reflection", "tls", "open_redirect",
                  "directory_listing", "verbose_errors", "version_banners")
_WSTG = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")
_TOP10 = re.compile(r"^A(0[1-9]|10):2025$")
_KEY = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
MAX_CUSTOM = 8

LEGACY_PROFILES = {"passive": "Passive (first build)", "active": "Active (first build)"}
_LEGACY_MODULES = ("injection", "xss", "traversal", "ssrf_redirect", "headers", "cookies_session", "disclosure")
LEGACY_PROFILES.update({f"module:{k}": f"Module {k} (first build)" for k in _LEGACY_MODULES})


class CategoryError(ValueError):
    """categories.yaml is malformed."""


@dataclass(frozen=True)
class Category:
    key: str
    title: str
    mode: str
    zap_active: tuple[int, ...] = ()
    zap_passive: tuple[int, ...] = ()
    builtin: tuple[str, ...] = ()
    cwe: tuple[int, ...] = ()
    wstg: tuple[str, ...] = ()
    top10: tuple[str, ...] = ()
    remediation: str = ""

    @property
    def runnable(self) -> bool:
        return bool(self.zap_active or self.zap_passive or self.builtin)


def _ints(v, where) -> tuple[int, ...]:
    if v is None:
        return ()
    if not isinstance(v, list) or not all(isinstance(i, int) and not isinstance(i, bool) and i >= 0 for i in v):
        raise CategoryError(f"{where}: expected a list of non-negative integers")
    return tuple(v)


def _strs(v, where, pattern=None) -> tuple[str, ...]:
    if v is None:
        return ()
    if not isinstance(v, list) or not all(isinstance(i, str) for i in v):
        raise CategoryError(f"{where}: expected a list of strings")
    if pattern is not None:
        bad = [i for i in v if not pattern.match(i)]
        if bad:
            raise CategoryError(f"{where}: malformed {bad}")
    return tuple(v)


def parse(text: str) -> dict[str, Category]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("categories"), dict):
        raise CategoryError("expected version: 1 and a categories mapping")
    out: dict[str, Category] = {}
    allowed = {"title", "mode", "zap_active", "zap_passive", "builtin", "cwe", "wstg", "top10", "remediation"}
    for key, c in data["categories"].items():
        w = f"category {key!r}"
        if not isinstance(key, str) or not _KEY.match(key):
            raise CategoryError(f"{w}: bad key")
        if not isinstance(c, dict) or set(c) - allowed:
            raise CategoryError(f"{w}: unknown fields {sorted(set(c) - allowed) if isinstance(c, dict) else c}")
        if c.get("mode") not in MODES:
            raise CategoryError(f"{w}: mode must be one of {MODES}")
        if not isinstance(c.get("title"), str) or not c["title"].strip():
            raise CategoryError(f"{w}: title missing")
        builtin = _strs(c.get("builtin"), f"{w} builtin")
        if set(builtin) - set(BUILTIN_CHECKS):
            raise CategoryError(f"{w}: unknown built-in checks {sorted(set(builtin) - set(BUILTIN_CHECKS))}")
        cwe = _ints(c.get("cwe"), f"{w} cwe")
        if set(cwe) & MAPPING_DISCOURAGED:
            raise CategoryError(f"{w}: CWE {sorted(set(cwe) & MAPPING_DISCOURAGED)} is discouraged for mapping")
        cat = Category(key, c["title"].strip(), c["mode"], _ints(c.get("zap_active"), f"{w} zap_active"),
                       _ints(c.get("zap_passive"), f"{w} zap_passive"), builtin, cwe,
                       _strs(c.get("wstg"), f"{w} wstg", _WSTG), _strs(c.get("top10"), f"{w} top10", _TOP10),
                       str(c.get("remediation") or "").strip())
        if cat.mode != "assisted-manual" and not cat.runnable:
            raise CategoryError(f"{w}: an {cat.mode} category needs at least one rule or check")
        out[key] = cat
    return out


@lru_cache(maxsize=1)
def load() -> dict[str, Category]:
    return parse(CATEGORIES_FILE.read_text(encoding="utf-8"))


def by_zap_rule() -> dict[int, Category]:
    """ZAP rule ID -> the first category that lists it."""
    out: dict[int, Category] = {}
    for c in load().values():
        for rid in c.zap_active + c.zap_passive:
            out.setdefault(rid, c)
    return out


def by_builtin() -> dict[str, Category]:
    out: dict[str, Category] = {}
    for c in load().values():
        for b in c.builtin:
            out.setdefault(b, c)
    return out


# ---- profiles -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    """What a profile may run. `None` for a rule set means "ZAP's own full set"."""
    key: str
    kind: str                                  # quick | full | specific | custom | ai | standard
    categories: tuple[str, ...] = ()
    spider: bool = True
    ajax_spider: bool = False
    passive_rules: tuple[int, ...] | None = None
    active_rules: tuple[int, ...] | None = ()  # () = no active scan
    builtin: tuple[str, ...] = field(default=BUILTIN_CHECKS)
    advisor: bool = False

    @property
    def sends_attacks(self) -> bool:
        return self.active_rules is None or bool(self.active_rules)


def plan(key: str) -> Plan:
    """The plan for a profile key, or ValueError with a readable reason."""
    cats = load()
    if key == "quick":
        return Plan(key, "quick")
    if key == "full":
        return Plan(key, "full", ajax_spider=True, active_rules=None)
    if key == "ai":
        return Plan(key, "ai", advisor=True)
    kind, _, rest = key.partition(":")
    if kind == "standard":
        from triage import standards
        try:
            std = standards.get(rest)
        except standards.StandardError:
            raise ValueError("unknown standard") from None
        sel = [cats[n] for n in std.runnable_categories()]
        uniq = lambda xs: tuple(dict.fromkeys(xs))  # noqa: E731
        return Plan(key, "standard", tuple(c.key for c in sel), passive_rules=uniq(r for c in sel for r in c.zap_passive),
                    active_rules=uniq(r for c in sel for r in c.zap_active), builtin=uniq(b for c in sel for b in c.builtin))
    if kind not in ("specific", "custom") or not rest:
        raise ValueError("unknown scan type")
    names = rest.split(",")
    if kind == "specific" and len(names) != 1:
        raise ValueError("a specific scan takes exactly one category")
    if kind == "custom" and not 2 <= len(names) <= MAX_CUSTOM:
        raise ValueError(f"a custom scan takes 2 to {MAX_CUSTOM} categories")
    if len(set(names)) != len(names) or names != sorted(names):
        raise ValueError("categories must be listed once each, in sorted order")
    unknown = [n for n in names if n not in cats]
    if unknown:
        raise ValueError(f"unknown category {unknown[0][:40]!r}")
    manual = [n for n in names if not cats[n].runnable]
    if manual:
        c = cats[manual[0]]
        raise ValueError(f"{c.title} is assisted-manual: there is no automated check; follow {', '.join(c.wstg)}")
    sel = [cats[n] for n in names]
    uniq = lambda xs: tuple(dict.fromkeys(xs))  # noqa: E731
    return Plan(key, kind, tuple(names), passive_rules=uniq(r for c in sel for r in c.zap_passive),
                active_rules=uniq(r for c in sel for r in c.zap_active), builtin=uniq(b for c in sel for b in c.builtin))


def custom_key(names: list[str]) -> str:
    names = sorted(set(n.strip() for n in names if n.strip()))
    return f"custom:{','.join(names)}" if len(names) > 1 else (f"specific:{names[0]}" if names else "custom:")


def profile_label(key: str) -> str:
    if key in LEGACY_PROFILES:
        return LEGACY_PROFILES[key]
    try:
        p = plan(key)
    except ValueError:
        return key
    cats = load()
    if p.kind == "quick":
        return "Quick: spider, passive rules and built-in checks (no attack requests)"
    if p.kind == "full":
        return "Full: spider, AJAX spider, passive rules, active scan and built-in checks (attack requests)"
    if p.kind == "ai":
        return "AI-Assisted: Quick, then the AI proposes categories; each runs only after approval"
    if p.kind == "standard":
        from triage import standards
        return f"Standard: {standards.get(key.partition(':')[2]).label} ({len(p.categories)} categories, attack requests)"
    titles = ", ".join(cats[n].title for n in p.categories)
    return f"{'Specific' if p.kind == 'specific' else 'Custom'}: {titles}" + (" (attack requests)" if p.sends_attacks else " (no attack requests)")


def short_label(key: str) -> str:
    """The name people see in lists and headings ("Full scan", "OWASP Top 10 2025"); profile_label has the detail."""
    if key in LEGACY_PROFILES:
        return LEGACY_PROFILES[key]
    try:
        p = plan(key)
    except ValueError:
        return key
    if p.kind in ("quick", "full", "ai"):
        return {"quick": "Quick scan", "full": "Full scan", "ai": "AI-assisted scan"}[p.kind]
    if p.kind == "standard":
        from triage import standards
        return standards.get(key.partition(":")[2]).label
    if p.kind == "specific":
        return load()[p.categories[0]].title
    return f"Custom ({len(p.categories)} categories)"


def startable_profiles() -> dict[str, str]:
    """Profile keys a person can pick in the form (custom is built from ticked categories)."""
    from triage import standards
    out = {k: profile_label(k) for k in ("quick", "full", "ai")}
    for k in standards.load():
        out[f"standard:{k}"] = profile_label(f"standard:{k}")
    for k, c in load().items():
        if c.runnable:
            out[f"specific:{k}"] = profile_label(f"specific:{k}")
    return out


def split_known(wanted, available: set[int]) -> tuple[list[int], list[int]]:
    """Return (ids ZAP has, ids it does not have)."""
    return [i for i in wanted if i in available], [i for i in wanted if i not in available]
