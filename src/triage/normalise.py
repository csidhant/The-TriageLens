"""One scale for every tool (Module 4): severity, confidence, CWE from the alert name, and category.

Severity:   Critical, High, Medium, Low, Info
Confidence: High, Medium, Low

    tool value                         severity          tool value                      confidence
    ZAP riskcode 3 / "High"            High              ZAP 4 "Confirmed", 3 "High"     High
    ZAP 2 / "Medium"                   Medium            ZAP 2 "Medium"                  Medium
    ZAP 1 / "Low"                      Low               ZAP 1 "Low"                     Low
    ZAP 0 / "Informational"            Info              ZAP 0 "False Positive"          Low (and flagged)
    Burp "High" / "Medium" / "Low"     same              Burp "Certain"                  High
    Burp "Information"                 Info              Burp "Firm"                     Medium
    "Critical" (some tools)            Critical          Burp "Tentative"                Low

Neither ZAP nor Burp reports "Critical"; the level exists so other tools fit the same scale.

CWE from the name: when a tool gives no CWE (Burp saved items, some ZAP alerts with cweid -1/0),
`cwe_for_name` looks the alert name up in CWE_BY_NAME. Where ZAP itself reports a CWE for the same issue,
the table uses ZAP's CWE, so the same issue from two tools gets the same CWE. Unknown names get None:
nothing is guessed.
"""

from __future__ import annotations

import re

from triage import scancats

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
CONFIDENCES = ("High", "Medium", "Low")

_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "informational": "Info",
        "information": "Info", "info": "Info", "3": "High", "2": "Medium", "1": "Low", "0": "Info"}
_CONF = {"confirmed": "High", "certain": "High", "high": "High", "firm": "Medium", "medium": "Medium",
         "tentative": "Low", "low": "Low", "false positive": "Low", "4": "High", "3": "High", "2": "Medium",
         "1": "Low", "0": "Low"}


def severity(raw) -> str | None:
    """A tool's severity on the common scale, or None if it gave none or an unknown value."""
    return _SEV.get(str(raw).strip().lower()) if raw is not None and str(raw).strip() else None


def confidence(raw) -> str | None:
    return _CONF.get(str(raw).strip().lower()) if raw is not None and str(raw).strip() else None


def tool_says_false_positive(raw) -> bool:
    return str(raw or "").strip().lower() in ("false positive", "0")


def severity_rank(s: str | None) -> int | None:
    return {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}.get(s or "")


def confidence_rank(c: str | None) -> int | None:
    return {"Low": 1, "Medium": 2, "High": 3}.get(c or "")


# Alert name -> CWE, for findings whose tool gave none. First match wins; patterns are case-insensitive.
# Sources: ZAP 2.17.0 alert CWEs (for ZAP names) and Burp's issue definitions (for Burp names).
CWE_BY_NAME: list[tuple[str, int]] = [
    (r"\bsql injection\b|\bsqli\b", 89),
    (r"\b(os )?command injection\b|remote os command", 78),
    (r"template injection", 1336),
    (r"(server side )?code injection", 94),
    (r"xml external entit|\bxxe\b", 611),
    (r"xpath injection", 643),
    (r"crlf|header injection|http response splitting", 113),
    (r"cross[- ]site scripting|\bxss\b", 79),
    (r"path traversal|directory traversal|file path manipulation", 22),
    (r"(remote )?file inclusion", 98),
    (r"server[- ]side request forgery|\bssrf\b|external service interaction", 918),
    (r"open redirect|external redirect|off-site redirect", 601),
    (r"content security policy|\bcsp\b", 693),
    (r"clickjacking|frameable response|anti-clickjacking|x-frame-options", 1021),
    (r"x-content-type-options|content-type-options|nosniff", 693),
    (r"strict[- ]transport[- ]security|\bhsts\b", 319),
    (r"cookie.*httponly|httponly", 1004),
    (r"cookie.*secure flag|secure flag|cookie without secure", 614),
    (r"samesite", 1275),
    (r"cross[- ]site request forgery|\bcsrf\b|anti-csrf", 352),
    (r"cross[- ]domain misconfiguration|cors|cross-origin resource sharing|access-control-allow-origin", 942),
    (r"directory (listing|browsing)", 548),
    (r"stack trace|error message|debug error|application error disclosure", 209),
    (r"vulnerable js library|known vulnerabilit|outdated", 1395),
    (r"version|server leaks|x-powered-by|banner", 497),
    (r"suspicious comments", 615),
    (r"private ip disclosure", 497),
    (r"timestamp disclosure", 497),
    (r"session id in url|session token in url", 598),
    (r"\.env|\.htaccess|hidden file|backup file|source code disclosure", 538),
]
_COMPILED = [(re.compile(p, re.I), c) for p, c in CWE_BY_NAME]


def cwe_for_name(name: str) -> int | None:
    for rx, cwe in _COMPILED:
        if rx.search(name or ""):
            return cwe
    return None


def _cwe_to_category() -> dict[int, str]:
    out: dict[int, str] = {}
    for c in scancats.load().values():
        for w in c.cwe:
            out.setdefault(w, c.key)
    # ZAP reports some issues under CWEs that the category file does not list (it avoids discouraged ones).
    out.setdefault(693, "security_headers")
    out.setdefault(264, "cors")
    out.setdefault(598, "session_management")
    out.setdefault(200, "information_disclosure")
    out.setdefault(16, "security_headers")
    return out


_NAME_CATEGORY = [
    (r"cookie", "cookies"), (r"content security policy|\bcsp\b|x-content-type|clickjacking|frame|strict-transport|hsts|referrer-policy",
                             "security_headers"),
    (r"cors|cross-domain|cross-origin", "cors"), (r"version|server leaks|x-powered-by|banner", "version_disclosure"),
    (r"directory (listing|browsing)", "directory_listing"), (r"error|stack trace", "error_handling"),
]
_NAME_CAT_RX = [(re.compile(p, re.I), k) for p, k in _NAME_CATEGORY]


def category_for(name: str, cwe: int | None, zap_rule: str | None = None) -> str:
    """categories.yaml key: by ZAP rule ID, then by CWE, then by name; 'other' if none fits."""
    if zap_rule and str(zap_rule).isdigit():
        c = scancats.by_zap_rule().get(int(zap_rule))
        if c:
            return c.key
    if cwe:
        k = _cwe_to_category().get(cwe)
        if k:
            return k
    for rx, k in _NAME_CAT_RX:
        if rx.search(name or ""):
            return k
    w = cwe_for_name(name)
    if w:
        return _cwe_to_category().get(w, "other")
    return "other"
