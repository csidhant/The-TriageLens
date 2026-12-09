"""MITRE CWE: the official XML catalogue, restricted to the CWE ids this project's categories use.

Kept per weakness: name, description, extended description, consequences, detection methods,
mitigations and MITRE's own mapping note. Demonstrative examples (code) and observed examples
(CVE lists) are left out. Chunk ids are "CWE-<n>#k", so they share a document id with the
hand-written "CWE-<n>" seed record and a search returns only the better of the two.
"""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile

from triage.categories import categorise_name, known_cwes
from triage.kbsources import IngestReport, SourceError, chunk, record_base

MAX_XML = 120 * 1024 * 1024


def _xml_bytes(blobs: dict[str, bytes]) -> bytes:
    (data,) = blobs.values()
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                members = [i for i in zf.infolist() if i.filename.endswith(".xml")]
                if len(members) != 1 or members[0].file_size > MAX_XML:
                    raise SourceError("the CWE zip must hold exactly one XML file of a sane size")
                data = zf.read(members[0])
        except zipfile.BadZipFile as exc:
            raise SourceError(f"the CWE zip could not be read: {exc}") from None
    low = data.lower()
    if b"<!doctype" in low or b"<!entity" in low:
        raise SourceError("the CWE XML has a DOCTYPE or ENTITY declaration; refused for safety")
    return data


def _text(el: ET.Element | None) -> str:
    if el is None:
        return ""
    return re.sub(r"\s+", " ", " ".join(el.itertext())).strip()


def markdown_for(w: ET.Element, ns: str) -> str:
    def find(path):
        return w.find(path.replace("{ns}", ns))

    parts = [f"# CWE-{w.get('ID')}: {w.get('Name')}", "", "## Description", "", _text(find("{ns}Description"))]
    ext = _text(find("{ns}Extended_Description"))
    if ext:
        parts += ["", ext]
    cons = []
    for c in w.findall(f"{ns}Common_Consequences/{ns}Consequence"):
        scope = ", ".join(_text(s) for s in c.findall(f"{ns}Scope"))
        impact = ", ".join(_text(s) for s in c.findall(f"{ns}Impact"))
        if scope or impact:
            cons.append(f"- {scope}: {impact}")
    if cons:
        parts += ["", "## Common consequences", "", *cons]
    det = []
    for d in w.findall(f"{ns}Detection_Methods/{ns}Detection_Method"):
        method, desc = _text(d.find(f"{ns}Method")), _text(d.find(f"{ns}Description"))
        if desc:
            det.append(f"- {method}: {desc}" if method else f"- {desc}")
    if det:
        parts += ["", "## Detection methods", "", *det]
    mit = []
    for m in w.findall(f"{ns}Potential_Mitigations/{ns}Mitigation"):
        phase = ", ".join(_text(p) for p in m.findall(f"{ns}Phase"))
        desc = _text(m.find(f"{ns}Description"))
        if desc:
            mit.append(f"- {phase}: {desc}" if phase else f"- {desc}")
    if mit:
        parts += ["", "## Potential mitigations", "", *mit]
    usage = _text(find("{ns}Mapping_Notes/{ns}Usage"))
    rationale = _text(find("{ns}Mapping_Notes/{ns}Rationale"))
    if usage:
        parts += ["", "## Mapping note", "", f"MITRE vulnerability-mapping usage: {usage}. {rationale}".strip()]
    return "\n".join(parts)


def parse(entry: dict, blobs: dict[str, bytes], cwe_ids: list[int] | None = None) -> tuple[list[dict], IngestReport]:
    try:
        root = ET.fromstring(_xml_bytes(blobs))
    except ET.ParseError as exc:
        raise SourceError(f"the CWE XML could not be read: {exc}") from None
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    version = root.get("Version", "")
    entry = dict(entry, ref=f"CWE v{version}" if version else entry["ref"])
    report = IngestReport("cwe", entry["ref"], skipped=[])
    wanted = sorted(set(cwe_ids if cwe_ids is not None else known_cwes()))
    by_id = {int(w.get("ID")): w for w in root.iter(f"{ns}Weakness") if (w.get("ID") or "").isdigit()}
    out = []
    for n in wanted:
        w = by_id.get(n)
        if w is None:
            report.skipped.append(f"CWE-{n}: not a weakness entry in this catalogue (it may be a category or view)")
            continue
        if w.get("Status") == "Deprecated":
            report.skipped.append(f"CWE-{n}: deprecated")
            continue
        cleaned = chunk.clean(markdown_for(w, ns))
        report.add_cleaning(cleaned)
        parts = chunk.chunks(cleaned.sections)
        if not parts:
            report.skipped.append(f"CWE-{n}: no text left after cleaning")
            continue
        report.documents += 1
        cat = categorise_name(w.get("Name", ""), n)
        for k, (heading, text) in enumerate(parts, 1):
            out.append(record_base(
                entry, id=f"CWE-{n}#{k}", title=f"CWE-{n} {w.get('Name')}" + (f" - {heading}" if heading else ""),
                category=cat, source_url=f"https://cwe.mitre.org/data/definitions/{n}.html", kind="cwe",
                summary=text, cwe=[n]))
    report.records = len(out)
    return out, report
