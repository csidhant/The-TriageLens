"""Knowledge-base source importers (brief module 1): fetch once, record a manifest, parse, chunk.

Pipeline:  `triage kb-fetch SOURCE`  downloads a fixed, pinned file set into data/kb/raw/ and records
           its URL, ref, date, licence and sha256 in data/kb/raw/manifest.json;
           `triage kb-ingest SOURCE` checks the sha256 again, parses and chunks the raw files into
           knowledge records (kb.validate_record rules apply) and imports them, replacing that source's
           earlier records; `triage kb-build` then rebuilds the index.

Only the addresses in SOURCES are ever fetched; nothing is fetched during scans or analysis, and no
finding or evidence is ever sent anywhere. Downloads are parsed in memory (no archive is unpacked to
disk), size-capped, and XML with a DOCTYPE or ENTITY is refused.

Sources: MITRE CWE and CAPEC (XML), OWASP WSTG (markdown from its GitHub repo, pinned tag or commit),
a curated list of OWASP Cheat Sheets and the OWASP Top 10:2025 pages (markdown, pinned commits), and NVD
CVE records for the exact software versions in the lab. HackerOne stays out of scope (build plan).
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_RAW = "data/kb/raw"
MAX_DOWNLOAD = 60 * 1024 * 1024
USER_AGENT = "triage-kb-fetch/1"

WSTG_DEFAULT_REF = "v4.2"
CHEATSHEETS_DEFAULT_REF = "560f4909c65fd272ee04b6c4e4b4c0c94e87f108"  # CheatSheetSeries master on 2026-12-08
TOP10_DEFAULT_REF = "3a31f35346c3f4e90f350395124382fa53af2afe"  # OWASP/Top10 master on 2026-12-08
NVD_DELAY_S = 6.5  # the NVD API allows 5 requests in 30 seconds without a key


class SourceError(ValueError):
    pass


@dataclass(frozen=True)
class Source:
    name: str
    title: str
    licence: str
    licence_url: str
    homepage: str


SOURCES = {
    "cwe": Source("cwe", "MITRE CWE", "CWE Terms of Use (free to use, reproduce and distribute with attribution)",
                  "https://cwe.mitre.org/about/termsofuse.html", "https://cwe.mitre.org/"),
    "wstg": Source("wstg", "OWASP WSTG", "CC BY-SA 4.0", "https://github.com/OWASP/wstg/blob/master/LICENSE",
                   "https://owasp.org/www-project-web-security-testing-guide/"),
    "cheatsheets": Source("cheatsheets", "OWASP Cheat Sheet Series", "CC BY-SA 4.0",
                          "https://github.com/OWASP/CheatSheetSeries/blob/master/LICENSE.md",
                          "https://cheatsheetseries.owasp.org/"),
    "capec": Source("capec", "MITRE CAPEC", "CAPEC Terms of Use (free to use, reproduce and distribute with attribution)",
                    "https://capec.mitre.org/about/termsofuse.html", "https://capec.mitre.org/"),
    "top10": Source("top10", "OWASP Top 10:2025", "CC BY-SA 4.0", "https://github.com/OWASP/Top10/blob/master/LICENSE",
                    "https://owasp.org/Top10/2025/"),
    "nvd": Source("nvd", "NVD", "Public domain (U.S. government work); NVD terms of use apply",
                  "https://nvd.nist.gov/developers/terms-of-use", "https://nvd.nist.gov/"),
}
NAMES = tuple(SOURCES)

_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str, max_bytes: int = MAX_DOWNLOAD, timeout_s: float = 120) -> bytes:
    if not url.startswith("https://"):
        raise SourceError(f"only https downloads are allowed: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 - fixed https addresses only
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SourceError(f"{url} is larger than {max_bytes} bytes; refused")
    return data


def source_urls(name: str, ref: str | None = None) -> tuple[str, dict[str, str]]:
    """The ref used and {file name in raw dir: https URL} for one source. Only these URLs are ever fetched."""
    from triage.kbsources import cheatsheets

    if name == "cwe":
        return "latest", {"cwec_latest.xml.zip": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"}
    if name == "wstg":
        ref = ref or WSTG_DEFAULT_REF
        if not _REF_RE.fullmatch(ref):
            raise SourceError(f"not a valid tag or commit: {ref!r}")
        kind = "tags/" if not re.fullmatch(r"[0-9a-f]{40}", ref) else ""
        return ref, {f"wstg-{ref}.tar.gz": f"https://codeload.github.com/OWASP/wstg/tar.gz/{'refs/' + kind if kind else ''}{ref}"}
    if name == "cheatsheets":
        ref = ref or CHEATSHEETS_DEFAULT_REF
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            raise SourceError("pin the cheat sheets to a full 40-character commit id")
        base = f"https://raw.githubusercontent.com/OWASP/CheatSheetSeries/{ref}/cheatsheets/"
        return ref, {f"cheatsheets-{ref[:7]}/{slug}_Cheat_Sheet.md": f"{base}{slug}_Cheat_Sheet.md"
                     for slug, _cat in cheatsheets.CURATED}
    if name == "capec":
        return "latest", {"capec_latest.xml": "https://capec.mitre.org/data/xml/capec_latest.xml"}
    if name == "top10":
        from triage.kbsources import top10

        ref = ref or TOP10_DEFAULT_REF
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            raise SourceError("pin the Top 10 to a full 40-character commit id")
        base = f"https://raw.githubusercontent.com/OWASP/Top10/{ref}/2025/docs/en/"
        return ref, {f"top10-{ref[:7]}/{n}.md": f"{base}{n}.md" for n, _cat in top10.RISKS}
    if name == "nvd":
        from urllib.parse import quote

        from triage.kbsources import nvd

        return "lab-cpes", {f"nvd/{n}.json": nvd.API + quote(cpe, safe=":*") for n, cpe, _tag in nvd.LAB_CPES}
    raise SourceError(f"unknown source {name!r}; choose from {', '.join(SOURCES)}")


def read_manifest(raw_dir: str | Path) -> dict:
    p = Path(raw_dir) / "manifest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"sources": {}}


def fetch(name: str, raw_dir: str | Path = DEFAULT_RAW, ref: str | None = None, downloader=download) -> dict:
    """Download one source into raw_dir and record it in the manifest. Returns its manifest entry."""
    src = SOURCES.get(name)
    if src is None:
        raise SourceError(f"unknown source {name!r}; choose from {', '.join(SOURCES)}")
    ref, urls = source_urls(name, ref)
    raw = Path(raw_dir)
    files = {}
    for i, (rel, url) in enumerate(urls.items()):
        if name == "nvd" and i and downloader is download:
            import time
            time.sleep(NVD_DELAY_S)
        data = downloader(url)
        dest = raw / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        files[rel] = {"url": url, "sha256": sha256(data), "bytes": len(data)}
    entry = {"name": name, "title": src.title, "ref": ref, "fetched_at": _now(), "licence": src.licence,
             "licence_url": src.licence_url, "homepage": src.homepage, "files": files}
    manifest = read_manifest(raw)
    manifest["sources"][name] = entry
    (raw / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return entry


def load_verified(name: str, raw_dir: str | Path = DEFAULT_RAW) -> tuple[dict, dict[str, bytes]]:
    """The manifest entry and file bytes for a fetched source, after checking every sha256."""
    entry = read_manifest(raw_dir)["sources"].get(name)
    if entry is None:
        raise SourceError(f"{name} has not been fetched: run `triage kb-fetch {name}` first")
    blobs = {}
    for rel, meta in entry["files"].items():
        p = Path(raw_dir) / rel
        if not p.is_file():
            raise SourceError(f"{p} is missing; fetch {name} again")
        data = p.read_bytes()
        if sha256(data) != meta["sha256"]:
            raise SourceError(f"{p} does not match the sha256 recorded when it was fetched; fetch {name} again")
        blobs[rel] = data
    return entry, blobs


@dataclass
class IngestReport:
    source: str
    ref: str
    documents: int = 0
    records: int = 0
    dropped_payload_lines: int = 0
    dropped_lab_lines: int = 0
    dropped_code_blocks: int = 0
    skipped: list[str] | None = None

    def add_cleaning(self, c) -> None:
        self.dropped_payload_lines += c.dropped_payload_lines
        self.dropped_lab_lines += c.dropped_lab_lines
        self.dropped_code_blocks += c.dropped_code_blocks


def parse(name: str, raw_dir: str | Path = DEFAULT_RAW, cwe_ids: list[int] | None = None) -> tuple[list[dict], IngestReport]:
    """Records for one fetched source (not yet imported)."""
    from triage.kbsources import capec, cheatsheets, cwe, nvd, top10, wstg

    entry, blobs = load_verified(name, raw_dir)
    if name == "cwe":
        return cwe.parse(entry, blobs, cwe_ids)
    if name == "capec":
        return capec.parse(entry, blobs, cwe_ids)
    if name == "top10":
        return top10.parse(entry, blobs)
    if name == "nvd":
        return nvd.parse(entry, blobs)
    if name == "wstg":
        return wstg.parse(entry, blobs)
    if name == "cheatsheets":
        return cheatsheets.parse(entry, blobs)
    raise SourceError(f"unknown source {name!r}")


def record_base(entry: dict, **kw) -> dict:
    base = {"source": entry["title"], "license": entry["licence"], "source_tag": "general",
            "attribution": f"Text from {entry['title']} ({entry['ref']}, fetched {entry['fetched_at'][:10]}), "
                           f"{entry['licence']}. Split into chunks, code examples and lab-specific lines removed by this project."}
    base.update(kw)
    return base
