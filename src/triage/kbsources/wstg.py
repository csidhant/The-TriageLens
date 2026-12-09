"""OWASP Web Security Testing Guide: one document per test case, found by the ID table at its top.

Works for the v4.2 layout (document/4-Web_Application_Security_Testing/...) and for later layouts
(document/06-Configuration_and_Deployment_Management/...), because a test is recognised by its
"|WSTG-XXXX-NN|" table, not by its path. Test IDs differ between versions (the Content Security
Policy test does not exist in v4.2; on the 2026 development branch it is WSTG-CONF-10), so the
version is part of every record's attribution and the category comes from the test title.
"""

from __future__ import annotations

import io
import re
import tarfile

from triage.categories import categorise_name
from triage.kbsources import IngestReport, SourceError, chunk, record_base

MAX_MEMBER = 2 * 1024 * 1024
_ID = re.compile(r"\|\s*(WSTG-[A-Z]{4}-\d{2})\s*\|")
_TITLE = re.compile(r"^#\s+(.+?)\s*$", re.M)

# Title words decide the category; checked in order, before the family fallback.
_TITLE_RULES: list[tuple[str, str]] = [
    (r"content security policy|strict transport|clickjacking|browser security controls|security headers?",
     "Security headers"),
    (r"cross[- ]site request forgery", "CSRF"),
    (r"cross[- ]site scripting", "Cross-site scripting"),
    (r"sql injection", "SQL injection"),
    (r"server[- ]side request forgery", "SSRF"),
    (r"insecure direct object", "IDOR"),
    (r"directory traversal|path traversal|file inclusion", "Directory traversal"),
    (r"command injection", "Command injection"),
    (r"xml injection|xml external", "XXE"),
    (r"upload", "File upload"),
    (r"redirect", "Open redirect"),
    (r"cross[- ]origin resource sharing|\bcors\b", "Security misconfiguration"),
    (r"transport layer security|\btls\b|unencrypted channel|sensitive information sent via unencrypted", "TLS/SSL"),
    (r"error handling|stack trace|improper error|information leakage|fingerprint|backup", "Information disclosure"),
    (r"authori[sz]ation|privilege escalation", "Broken access control"),
    (r"session|cookie", "Session management"),
    (r"authentication|password|lock ?out|credential|remember", "Authentication"),
    (r"\bapi\b|graphql", "API security"),
]
_FAMILY = {"INFO": "Information disclosure", "CONF": "Security misconfiguration", "IDNT": "Authentication",
           "ATHN": "Authentication", "ATHZ": "Broken access control", "SESS": "Session management",
           "ERRH": "Information disclosure", "CRYP": "TLS/SSL", "APIT": "API security"}


def category_for(test_id: str, title: str) -> str:
    low = title.lower()
    for pattern, cat in _TITLE_RULES:
        if re.search(pattern, low):
            return cat
    family = test_id.split("-")[1]
    return _FAMILY.get(family) or categorise_name(title)


def page_url(ref: str, path: str) -> str:
    """Where a reader finds the same text: the published v4.2 page, or the file at the pinned commit."""
    if ref == "v4.2" and "/document/4-Web_Application_Security_Testing/" in path:
        tail = path.split("/document/", 1)[1].removesuffix(".md")
        return f"https://owasp.org/www-project-web-security-testing-guide/v42/{tail}"
    tail = path.split("/", 1)[1] if "/" in path else path
    return f"https://github.com/OWASP/wstg/blob/{ref}/{tail}"


def documents(archive: bytes) -> list[tuple[str, str, str, str]]:
    """(test id, title, member path, markdown) for every test case in a WSTG tarball."""
    docs = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz")
    except tarfile.TarError as exc:
        raise SourceError(f"the WSTG archive could not be read: {exc}") from None
    with tf:
        for m in tf.getmembers():
            if not (m.isfile() and m.name.endswith(".md") and "/document/" in m.name) or m.size > MAX_MEMBER:
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            md = fh.read().decode("utf-8", errors="replace")
            ident = _ID.search(md[:800])
            title = _TITLE.search(md[:800])
            if ident and title:
                docs.append((ident.group(1), title.group(1).strip(), m.name, md))
    docs.sort(key=lambda d: d[0])
    seen, unique = set(), []
    for d in docs:  # one file per id; a later duplicate (for example a translation) is ignored
        if d[0] not in seen:
            seen.add(d[0])
            unique.append(d)
    return unique


def parse(entry: dict, blobs: dict[str, bytes]) -> tuple[list[dict], IngestReport]:
    report = IngestReport("wstg", entry["ref"], skipped=[])
    (archive,) = blobs.values()
    out = []
    for test_id, title, path, md in documents(archive):
        cleaned = chunk.clean(md)
        report.add_cleaning(cleaned)
        parts = chunk.chunks(cleaned.sections)
        if not parts:
            report.skipped.append(f"{test_id}: no text left after cleaning")
            continue
        report.documents += 1
        cat = category_for(test_id, title)
        for n, (heading, text) in enumerate(parts, 1):
            out.append(record_base(
                entry, id=f"{test_id}#{n}", title=f"{test_id} {title}" + (f" - {heading}" if heading and heading != title else ""),
                category=cat, source_url=page_url(entry["ref"], path), kind="wstg", summary=text,
                references=[test_id]))
    report.records = len(out)
    return out, report
