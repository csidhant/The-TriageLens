"""De-duplication across instances and tools (FR3).

Key (proposal 7.1): (method, normalised path, parameter, CWE).

Decisions to defend in the viva:
- The host is dropped, so 127.0.0.1:3000 (Burp) and juice-shop:3000 (ZAP)
  count as the same application.
- The query string is dropped; the parameter name is its own key field.
- Path segments that are numbers, UUIDs or long hex strings become {id}, so
  /api/Users/1 and /api/Users/2 are one finding.
- Path case is kept: Juice Shop routes are case-sensitive.
- When a finding has no CWE, its alert name stands in, so two unrelated
  CWE-less alerts on the same URL are not merged.
- Within a group, the finding with the most evidence fields is kept (ties:
  ZAP before Burp, then the first seen); the others' ids go in merged_ids.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from urllib.parse import urlsplit

from triage.schema import Finding, SourceTool

_ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)


def normalise_path(url: str) -> str:
    path = urlsplit(url).path or "/"
    segments = ["{id}" if _ID_SEGMENT.match(s) else s for s in path.split("/")]
    norm = "/".join(segments)
    if len(norm) > 1:
        norm = norm.rstrip("/")
    return norm or "/"


def dedup_key(finding: Finding) -> tuple:
    vuln = f"CWE-{finding.cwe}" if finding.cwe else f"name:{finding.name.lower()}"
    return (finding.method.upper(), normalise_path(finding.url), finding.parameter, vuln)


def _rank(f: Finding) -> tuple:
    return (len(f.evidence), f.source == SourceTool.ZAP)


def merge(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Return (one finding per key, number of findings merged away)."""
    groups: OrderedDict[tuple, list[Finding]] = OrderedDict()
    for f in findings:
        groups.setdefault(dedup_key(f), []).append(f)
    kept: list[Finding] = []
    for members in groups.values():
        best = max(members, key=_rank)  # max keeps the first of equal ranks
        others = [m.id for m in members if m is not best]
        kept.append(best.model_copy(update={"merged_ids": best.merged_ids + others}))
    return kept, len(findings) - len(kept)
