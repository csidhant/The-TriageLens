"""Group the findings of one scan into issues, for reading (the scan page's Issues tab).

A scanner reports one finding per URL and parameter, so one missing header can be a hundred findings. People
fix issues, not rows: findings with the same name form one issue with its affected places inside. Grouping is
display only. It changes no finding, class or count, and reports still list every finding.
"""
from __future__ import annotations

from collections import Counter

from triage import normalise

SEVERITIES = normalise.SEVERITIES                      # Critical .. Info


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES)


def group(findings: list[dict]) -> list[dict]:
    """Issues, worst severity first, then most affected places."""
    by_name: dict[str, list[dict]] = {}
    for f in findings:
        by_name.setdefault(f["name"], []).append(f)
    out = []
    for name, items in by_name.items():
        sevs = [normalise.severity(f["severity"]) or "Info" for f in items]
        out.append({
            "name": name,
            "severity": min(sevs, key=sev_rank),
            "count": len(items),
            "category": items[0]["category"],
            "classes": Counter(f["decision"].final for f in items).most_common(),
            "cwe": sorted({str(c) for f in items for c in f["cwe"]}),
            "top10": sorted({str(c) for f in items for c in f["owasp_top10"]}),
            "remediation": next((f["remediation"] for f in items if f["remediation"]), ""),
            "injection": any(f.get("injection") for f in items),
            "findings": items,
        })
    out.sort(key=lambda g: (sev_rank(g["severity"]), -g["count"], g["name"]))
    return out


def severity_counts(findings: list[dict]) -> dict[str, int]:
    c = Counter(normalise.severity(f["severity"]) or "Info" for f in findings)
    return {s: c.get(s, 0) for s in SEVERITIES}
