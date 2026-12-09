"""OWASP Cheat Sheet Series: a curated list of sheets, one per project category, fetched at a pinned commit."""

from __future__ import annotations

import re

from triage.kbsources import IngestReport, chunk, record_base

# (file slug without "_Cheat_Sheet.md", category). Chosen to cover every category in categories.CATEGORIES
# that a cheat sheet exists for. Directory traversal has no dedicated sheet (Input Validation covers it).
CURATED: list[tuple[str, str]] = [
    ("Content_Security_Policy", "Security headers"),
    ("HTTP_Headers", "Security headers"),
    ("Clickjacking_Defense", "Security headers"),
    ("HTTP_Strict_Transport_Security", "Security headers"),
    ("SQL_Injection_Prevention", "SQL injection"),
    ("Query_Parameterization", "SQL injection"),
    ("Cross_Site_Scripting_Prevention", "Cross-site scripting"),
    ("DOM_based_XSS_Prevention", "Cross-site scripting"),
    ("Cross-Site_Request_Forgery_Prevention", "CSRF"),
    ("Server_Side_Request_Forgery_Prevention", "SSRF"),
    ("Insecure_Direct_Object_Reference_Prevention", "IDOR"),
    ("Authorization", "Broken access control"),
    ("Authentication", "Authentication"),
    ("Session_Management", "Session management"),
    ("Cookie_Theft_Mitigation", "Session management"),
    ("OS_Command_Injection_Defense", "Command injection"),
    ("File_Upload", "File upload"),
    ("XML_External_Entity_Prevention", "XXE"),
    ("Unvalidated_Redirects_and_Forwards", "Open redirect"),
    ("Error_Handling", "Information disclosure"),
    ("Logging", "Other"),
    ("Transport_Layer_Security", "TLS/SSL"),
    ("REST_Security", "API security"),
    ("Input_Validation", "Other"),
]
_TITLE = re.compile(r"^#\s+(.+?)\s*$", re.M)


def page_url(slug: str) -> str:
    return f"https://cheatsheetseries.owasp.org/cheatsheets/{slug}_Cheat_Sheet.html"


def parse(entry: dict, blobs: dict[str, bytes]) -> tuple[list[dict], IngestReport]:
    report = IngestReport("cheatsheets", entry["ref"], skipped=[])
    by_slug = {rel.rsplit("/", 1)[-1].removesuffix("_Cheat_Sheet.md"): data for rel, data in blobs.items()}
    out = []
    for slug, cat in CURATED:
        data = by_slug.get(slug)
        if data is None:
            report.skipped.append(f"{slug}: not in the fetched files")
            continue
        md = data.decode("utf-8", errors="replace")
        m = _TITLE.search(md[:500])
        title = m.group(1).strip() if m else slug.replace("_", " ") + " Cheat Sheet"
        cleaned = chunk.clean(md)
        report.add_cleaning(cleaned)
        parts = chunk.chunks(cleaned.sections)
        if not parts:
            report.skipped.append(f"{slug}: no text left after cleaning")
            continue
        report.documents += 1
        doc = "CS-" + slug.replace("_", "-")
        for n, (heading, text) in enumerate(parts, 1):
            out.append(record_base(
                entry, id=f"{doc}#{n}", title=f"OWASP {title}" + (f" - {heading}" if heading and heading != title else ""),
                category=cat, source_url=page_url(slug), kind="cheat-sheet", summary=text))
    report.records = len(out)
    return out, report
