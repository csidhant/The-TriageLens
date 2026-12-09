"""Import a ZAP JSON report into Findings (FR1).

Works with both ZAP report templates:
- "traditional-json" (what `-J` writes): alert, URL, parameter, attack,
  evidence string, but no HTTP messages.
- "traditional-json-plus": the same plus request/response headers and bodies
  for each instance. Use this one for the dataset, because condition C needs
  the HTTP evidence. The scan plans in lab/plans/ write it.

One alert *instance* (one URL + parameter) becomes one Finding. De-duplication
across instances and tools is a separate step (dedup.py, Week 3).
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path

from triage.schema import Evidence, Finding, SourceTool, excerpt_around, number_evidence

RISK = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
CONFIDENCE = {"0": "False Positive", "1": "Low", "2": "Medium", "3": "High", "4": "Confirmed"}

HEADER_CHARS = 800


def _strip_html(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", text or "")).strip()


def _finding_id(plugin_id: str, method: str, uri: str, param: str) -> str:
    key = f"{plugin_id}|{method}|{uri}|{param}".encode()
    return f"zap-{plugin_id}-{hashlib.sha1(key, usedforsecurity=False).hexdigest()[:10]}"


def _evidence_for(inst: dict) -> list[Evidence]:
    method = inst.get("method", "GET")
    uri = inst.get("uri", "")
    scanner_evidence = inst.get("evidence", "")
    return number_evidence(
        [
            ("request_line", f"{method} {uri}"),
            ("request_headers", (inst.get("request-header") or "")[:HEADER_CHARS]),
            ("request_body", excerpt_around(inst.get("request-body") or "", inst.get("attack", ""))),
            ("response_headers", (inst.get("response-header") or "")[:HEADER_CHARS]),
            ("response_body_excerpt", excerpt_around(inst.get("response-body") or "", scanner_evidence)),
            ("parameter", inst.get("param", "")),
            ("attack", inst.get("attack", "")),
            ("scanner_evidence", scanner_evidence),
            ("scanner_other_info", _strip_html(inst.get("otherinfo", ""))),
        ]
    )


def parse_report(data: dict) -> list[Finding]:
    findings: list[Finding] = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            plugin_id = str(alert.get("pluginid", ""))
            cwe_raw = str(alert.get("cweid", "")).strip()
            cwe = int(cwe_raw) if cwe_raw.isdigit() and int(cwe_raw) > 0 else None
            for inst in alert.get("instances", []):
                method = inst.get("method", "GET")
                uri = inst.get("uri", "")
                param = inst.get("param", "")
                findings.append(
                    Finding(
                        id=_finding_id(plugin_id, method, uri, param),
                        source=SourceTool.ZAP,
                        name=alert.get("alert") or alert.get("name", ""),
                        description=_strip_html(alert.get("desc", "")),
                        url=uri,
                        method=method,
                        parameter=param,
                        cwe=cwe,
                        scanner_risk=RISK.get(str(alert.get("riskcode", ""))),
                        scanner_confidence=CONFIDENCE.get(str(alert.get("confidence", ""))),
                        plugin_id=plugin_id,
                        evidence=_evidence_for(inst),
                    )
                )
    return findings


def load_report(path: str | Path) -> list[Finding]:
    with open(path, encoding="utf-8") as fh:
        return parse_report(json.load(fh))


def count_instances(data: dict) -> int:
    """Number of alert instances in a report: the FR1 check is len(findings) == this."""
    return sum(len(a.get("instances", [])) for s in data.get("site", []) for a in s.get("alerts", []))


def condition_a_verdict(finding: Finding) -> str | None:
    """Condition A (scanner alone), proposal section 8.2.

    High, Medium or Confirmed confidence counts as genuine; Low or False
    Positive counts as false positive. Manual Burp findings have no scanner
    rating, so condition A is undefined for them (None) and they are left out
    of the A comparison; the results say how many.
    """
    if finding.source != SourceTool.ZAP or finding.scanner_confidence is None:
        return None
    if finding.scanner_confidence in ("High", "Medium", "Confirmed"):
        return "genuine"
    return "false_positive"
