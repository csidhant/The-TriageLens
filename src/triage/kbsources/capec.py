"""MITRE CAPEC: attack patterns linked to the CWE ids this project's categories use.

Kept: description, extended description, prerequisites, indicators, consequences and mitigations.
A pattern is kept only when it links to a specific CWE: links through CWE ids MITRE discourages for
mapping (categories.MAPPING_DISCOURAGED, e.g. the CWE-693 pillar) connect unrelated attacks, so they
are ignored. Left out on purpose: the execution flow (step-by-step attack instructions), example instances and
skills, so the knowledge base describes how an attack shows up and how to stop it, not how to run it.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from triage.categories import MAPPING_DISCOURAGED, categorise_name, known_cwes
from triage.kbsources import IngestReport, SourceError, chunk, record_base
from triage.kbsources.cwe import _text, _xml_bytes

SKIP_STATUS = {"Deprecated", "Obsolete"}


def markdown_for(ap: ET.Element, ns: str) -> str:
    parts = [f"# CAPEC-{ap.get('ID')}: {ap.get('Name')}", "", "## Description", "", _text(ap.find(f"{ns}Description"))]
    ext = _text(ap.find(f"{ns}Extended_Description"))
    if ext:
        parts += ["", ext]
    for tag, heading in (("Prerequisites/{ns}Prerequisite", "Prerequisites"), ("Indicators/{ns}Indicator", "Indicators"),
                         ("Mitigations/{ns}Mitigation", "Mitigations")):
        items = [_text(e) for e in ap.findall(f"{ns}" + tag.replace("{ns}", ns))]
        items = [i for i in items if i]
        if items:
            parts += ["", f"## {heading}", "", *(f"- {i}" for i in items)]
    cons = []
    for c in ap.findall(f"{ns}Consequences/{ns}Consequence"):
        scope = ", ".join(_text(s) for s in c.findall(f"{ns}Scope"))
        impact = ", ".join(_text(s) for s in c.findall(f"{ns}Impact"))
        if scope or impact:
            cons.append(f"- {scope}: {impact}")
    if cons:
        parts += ["", "## Consequences", "", *cons]
    return "\n".join(parts)


def parse(entry: dict, blobs: dict[str, bytes], cwe_ids: list[int] | None = None) -> tuple[list[dict], IngestReport]:
    try:
        root = ET.fromstring(_xml_bytes(blobs))
    except ET.ParseError as exc:
        raise SourceError(f"the CAPEC XML could not be read: {exc}") from None
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    version = root.get("Version", "")
    entry = dict(entry, ref=f"CAPEC v{version}" if version else entry["ref"])
    report = IngestReport("capec", entry["ref"], skipped=[])
    wanted = set(cwe_ids if cwe_ids is not None else known_cwes()) - MAPPING_DISCOURAGED
    out = []
    for ap in root.iter(f"{ns}Attack_Pattern"):
        if ap.get("Status") in SKIP_STATUS:
            continue
        related = [int(w.get("CWE_ID")) for w in ap.findall(f"{ns}Related_Weaknesses/{ns}Related_Weakness")
                   if (w.get("CWE_ID") or "").isdigit()]
        linked = [c for c in related if c in wanted]
        if not linked:
            continue
        cleaned = chunk.clean(markdown_for(ap, ns))
        report.add_cleaning(cleaned)
        parts = chunk.chunks(cleaned.sections)
        if not parts:
            report.skipped.append(f"CAPEC-{ap.get('ID')}: no text left after cleaning")
            continue
        report.documents += 1
        cat = categorise_name(ap.get("Name", ""), linked[0])
        for k, (heading, text) in enumerate(parts, 1):
            out.append(record_base(
                entry, id=f"CAPEC-{ap.get('ID')}#{k}",
                title=f"CAPEC-{ap.get('ID')} {ap.get('Name')}" + (f" - {heading}" if heading else ""),
                category=cat, source_url=f"https://capec.mitre.org/data/definitions/{ap.get('ID')}.html",
                kind="capec", summary=text, cwe=sorted(set(linked))))
    report.records = len(out)
    return out, report
