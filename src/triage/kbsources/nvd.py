"""NVD CVE records for the exact software versions the lab runs (build plan: "only CVEs linked to
software in your labs").

The product list is fixed here from lab/docker-compose.yml. Each CVE is tagged with the lab it belongs
to, so Condition D excludes it by default like any other lab-specific record. On 2026-12-08 the NVD API
returned no CVE for any of these versions; an empty result is a valid result and is reported as such.
"""

from __future__ import annotations

import json

from triage import kb
from triage.categories import categorise_name
from triage.kbsources import IngestReport, SourceError, record_base

# (file name, CPE name, source tag). Update when lab/docker-compose.yml changes.
LAB_CPES: list[tuple[str, str, str]] = [
    ("juice-shop-20.3.0", "cpe:2.3:a:owasp:juice_shop:20.3.0:*:*:*:*:*:*:*", "juice-shop"),
    ("nginx-1.30.6", "cpe:2.3:a:f5:nginx:1.30.6:*:*:*:*:*:*:*", "juice-shop"),
]
API = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200&cpeName="
NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."


def _cwe(cve: dict) -> int | None:
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v[4:].isdigit():
                return int(v[4:])
    return None


def parse(entry: dict, blobs: dict[str, bytes]) -> tuple[list[dict], IngestReport]:
    report = IngestReport("nvd", entry["ref"], skipped=[])
    tags = {name: tag for name, _cpe, tag in LAB_CPES}
    out = []
    for rel, data in sorted(blobs.items()):
        name = rel.rsplit("/", 1)[-1].removesuffix(".json")
        try:
            doc = json.loads(data)
        except json.JSONDecodeError as exc:
            raise SourceError(f"{rel} is not valid NVD JSON: {exc}") from None
        vulns = doc.get("vulnerabilities", [])
        report.skipped.append(f"{name}: NVD returned {doc.get('totalResults', len(vulns))} CVE(s)")
        for v in vulns:
            cve = v.get("cve", {})
            cid = cve.get("id", "")
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            if not cid.startswith("CVE-") or not desc:
                continue
            if kb.PAYLOAD_RE.search(desc):
                report.dropped_payload_lines += 1
                report.skipped.append(f"{cid}: description contains payload-like text; not imported")
                continue
            cwe = _cwe(cve)
            report.documents += 1
            out.append(record_base(
                entry, id=cid, title=f"{cid} ({name})", category=categorise_name(desc, cwe),
                source_url=f"https://nvd.nist.gov/vuln/detail/{cid}", kind="cve", summary=desc[:3800],
                cwe=[cwe] if cwe else [], source_tag=tags.get(name, "general"),
                attribution=f"NVD record for {name}, fetched {entry['fetched_at'][:10]}. {NOTICE}"))
    report.records = len(out)
    return out, report
