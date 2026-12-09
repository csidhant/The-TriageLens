"""Vulnerability categories (one place, used by comparison, accuracy and reports).

A finding is put in a category from its CWE first and from keywords in its
alert name second. The list follows the categories in the project brief; every
finding gets exactly one, "Other" being the last resort.
"""

from __future__ import annotations

from triage.schema import Finding

CATEGORIES = (
    "SQL injection", "Cross-site scripting", "CSRF", "SSRF", "IDOR", "Broken access control",
    "Authentication", "Session management", "Security misconfiguration", "Directory traversal",
    "Command injection", "File upload", "XXE", "Open redirect", "Information disclosure",
    "Security headers", "TLS/SSL", "API security", "Other",
)

_CWE = {
    89: "SQL injection", 564: "SQL injection",
    79: "Cross-site scripting", 80: "Cross-site scripting", 83: "Cross-site scripting", 87: "Cross-site scripting",
    352: "CSRF", 918: "SSRF", 639: "IDOR",
    284: "Broken access control", 285: "Broken access control", 862: "Broken access control",
    863: "Broken access control", 269: "Broken access control", 425: "Broken access control",
    287: "Authentication", 306: "Authentication", 307: "Authentication", 521: "Authentication",
    798: "Authentication", 259: "Authentication", 620: "Authentication",
    384: "Session management", 613: "Session management", 614: "Session management", 1004: "Session management",
    1275: "Session management",
    16: "Security misconfiguration", 2: "Security misconfiguration", 933: "Security misconfiguration",
    942: "Security misconfiguration", 693: "Security headers", 1021: "Security headers", 1022: "Security headers",
    22: "Directory traversal", 23: "Directory traversal", 24: "Directory traversal",
    77: "Command injection", 78: "Command injection", 94: "Command injection", 95: "Command injection",
    434: "File upload", 611: "XXE", 601: "Open redirect",
    200: "Information disclosure", 209: "Information disclosure", 497: "Information disclosure",
    532: "Information disclosure", 538: "Information disclosure", 548: "Information disclosure",
    615: "Information disclosure", 540: "Information disclosure",
    295: "TLS/SSL", 319: "TLS/SSL", 326: "TLS/SSL", 327: "TLS/SSL", 757: "TLS/SSL",
}

_WORDS = (
    ("sql", "SQL injection"), ("cross site scripting", "Cross-site scripting"), ("cross-site scripting", "Cross-site scripting"),
    ("xss", "Cross-site scripting"), ("csrf", "CSRF"), ("anti-csrf", "CSRF"), ("request forgery", "CSRF"),
    ("ssrf", "SSRF"), ("server side request", "SSRF"), ("idor", "IDOR"), ("direct object", "IDOR"),
    ("access control", "Broken access control"), ("authoriz", "Broken access control"),
    ("session", "Session management"), ("cookie", "Session management"), ("authentic", "Authentication"),
    ("password", "Authentication"), ("path traversal", "Directory traversal"), ("directory traversal", "Directory traversal"),
    ("command injection", "Command injection"), ("upload", "File upload"), ("xxe", "XXE"), ("xml external", "XXE"),
    ("redirect", "Open redirect"), ("ssl", "TLS/SSL"), ("tls", "TLS/SSL"), ("certificate", "TLS/SSL"),
    ("content security policy", "Security headers"), ("csp", "Security headers"), ("x-frame", "Security headers"),
    ("x-content-type", "Security headers"), ("clickjacking", "Security headers"), ("strict-transport", "Security headers"),
    ("hsts", "Security headers"), ("header", "Security headers"), ("cors", "Security misconfiguration"),
    ("cross-domain", "Security misconfiguration"), ("misconfig", "Security misconfiguration"),
    ("disclosure", "Information disclosure"), ("leak", "Information disclosure"), ("exposed", "Information disclosure"),
    ("api", "API security"),
)


def categorise(f: Finding) -> str:
    return categorise_name(f.name, f.cwe)


def categorise_name(name: str, cwe: int | None = None) -> str:
    """The same rule as categorise(), for text that is not a Finding (for example a knowledge-base title)."""
    if cwe in _CWE:
        return _CWE[cwe]
    low = (name or "").lower()
    for word, cat in _WORDS:
        if word in low:
            return cat
    return "Other"


# CWE ids MITRE marks "Discouraged" or "Prohibited" for vulnerability mapping (Mapping_Notes/Usage in
# CWE v5.0, 2026-10-28): pillars and broad classes. As a link between records they match almost
# anything, so importers do not use them to connect other material (CAPEC patterns, Top 10 lists).
MAPPING_DISCOURAGED = frozenset({200, 269, 284, 285, 287, 613, 693})


def known_cwes() -> list[int]:
    """Every CWE id this project maps to a category."""
    return sorted(_CWE)
