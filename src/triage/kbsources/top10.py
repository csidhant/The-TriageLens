"""OWASP Top 10:2025: the ten risk pages from the OWASP/Top10 repository at a pinned commit.

The "List of Mapped CWEs" section is not stored as text; the CWE ids in it that this project's
categories use become the record's cwe list (minus the broad ids MITRE discourages for mapping). The score table and references are skipped.
"""

from __future__ import annotations

import re

from triage.categories import MAPPING_DISCOURAGED, known_cwes
from triage.kbsources import IngestReport, chunk, record_base

# (file name without .md, category used by this project)
RISKS: list[tuple[str, str]] = [
    ("A01_2025-Broken_Access_Control", "Broken access control"),
    ("A02_2025-Security_Misconfiguration", "Security misconfiguration"),
    ("A03_2025-Software_Supply_Chain_Failures", "Other"),
    ("A04_2025-Cryptographic_Failures", "TLS/SSL"),
    ("A05_2025-Injection", "SQL injection"),
    ("A06_2025-Insecure_Design", "Other"),
    ("A07_2025-Authentication_Failures", "Authentication"),
    ("A08_2025-Software_or_Data_Integrity_Failures", "Other"),
    ("A09_2025-Security_Logging_and_Alerting_Failures", "Other"),
    ("A10_2025-Mishandling_of_Exceptional_Conditions", "Information disclosure"),
]
_TITLE = re.compile(r"^#\s+(A\d\d:2025\s+[^!{\n]+)", re.M)
_ATTR = re.compile(r"\{:[^}]*\}")
_SKIP = re.compile(r"^(score table|list of mapped cwes)", re.I)


def page_url(name: str) -> str:
    return f"https://owasp.org/Top10/2025/{name}/"


def mapped_cwes(md: str) -> list[int]:
    m = re.search(r"^##\s+List of Mapped CWEs.*?$(.*?)(?=^#{1,2}\s|\Z)", md, re.M | re.S | re.I)
    if not m:
        return []
    known = set(known_cwes()) - MAPPING_DISCOURAGED
    return sorted({int(x) for x in re.findall(r"CWE-(\d+)", m.group(1))} & known)


def parse(entry: dict, blobs: dict[str, bytes]) -> tuple[list[dict], IngestReport]:
    report = IngestReport("top10", entry["ref"], skipped=[])
    by_name = {rel.rsplit("/", 1)[-1].removesuffix(".md"): data for rel, data in blobs.items()}
    out = []
    for name, cat in RISKS:
        data = by_name.get(name)
        if data is None:
            report.skipped.append(f"{name}: not in the fetched files")
            continue
        md = _ATTR.sub("", data.decode("utf-8", errors="replace"))
        m = _TITLE.search(md)
        title = m.group(1).strip() if m else name.replace("_", " ")
        cwes = mapped_cwes(md)
        cleaned = chunk.clean(md)
        report.add_cleaning(cleaned)
        sections = [(h, t) for h, t in cleaned.sections if not _SKIP.match(h)]
        parts = chunk.chunks([(h.rstrip(". "), t) for h, t in sections])
        if not parts:
            report.skipped.append(f"{name}: no text left after cleaning")
            continue
        report.documents += 1
        risk = name.split("_", 1)[0]
        for k, (heading, text) in enumerate(parts, 1):
            out.append(record_base(
                entry, id=f"T10-2025-{risk}#{k}", title=f"OWASP Top 10 {title}" + (f" - {heading}" if heading else ""),
                category=cat, source_url=page_url(name), kind="top10", summary=text, cwe=cwes,
                owasp=[f"{risk}:2025"]))
    report.records = len(out)
    return out, report
