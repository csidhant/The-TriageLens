"""Read a scanner report that someone uploaded: ZAP JSON, ZAP XML, Burp scan XML or Burp saved items.

The file is untrusted. Rules: a size cap, no XML ENTITY declarations or external DTDs (so no entity
expansion or external entities; Burp's own internal DOCTYPE is fine), a cap on the number of findings, and a format check by content,
never by file name.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from triage.parsers import burp, zap
from triage.schema import Finding, SourceTool, excerpt_around, number_evidence

MAX_BYTES = 20 * 1024 * 1024
MAX_FINDINGS = 5000
KINDS = {"zap_json": "ZAP report (JSON)", "zap_xml": "ZAP report (XML)",
         "burp_issues": "Burp scan issues (XML)", "burp_items": "Burp saved items (XML)"}


class UploadError(ValueError):
    """The file is not acceptable; the message is safe to show to the user."""


def _strip(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text or "")).strip()


def _refuse_entities(data: bytes) -> None:
    """Parse the whole file once with expat and refuse any ENTITY declaration or external DTD, wherever it is.

    The quick text check above reads only the start of the file; a long comment before the DOCTYPE could push a
    declaration past it. Here the parser itself reports every declaration, so position does not matter.
    (Python's XML parser never fetches external entities, and expat limits entity expansion; this is a second wall.)
    """
    import pyexpat

    def refuse(*_a):
        raise UploadError("XML with an ENTITY declaration or an external DTD is refused for safety")

    def doctype(_name, system_id, public_id, _internal):
        if system_id or public_id:
            refuse()

    pp = pyexpat.ParserCreate()
    pp.EntityDeclHandler = refuse
    pp.UnparsedEntityDeclHandler = refuse
    pp.ExternalEntityRefHandler = refuse
    pp.StartDoctypeDeclHandler = doctype
    try:
        pp.Parse(data, True)
    except pyexpat.ExpatError as exc:
        raise UploadError(f"the XML could not be read: {exc}") from None


def _xml_root(data: bytes) -> ET.Element:
    head = data[:4096].lstrip().lower()
    if head.startswith((b"%pdf", b"pk\x03\x04", b"\xd0\xcf\x11\xe0")):
        raise UploadError("this is a PDF, Office or zip file, not an XML or JSON report. Export the report from ZAP or Burp "
                          "as XML or JSON and import that file")
    low = data[:200000].lower()
    dt = low.find(b"<!doctype")
    if b"<!entity" in low or (dt >= 0 and re.search(rb"<!doctype[^>\[]*\b(system|public)\b", low[dt:dt + 2000])):
        # Burp's own export carries a harmless internal DTD, so a plain DOCTYPE is allowed.
        raise UploadError("XML with an ENTITY declaration or an external DTD is refused for safety")
    if not head.startswith((b"<?xml", b"<")):
        raise UploadError("this is not an XML file")
    _refuse_entities(data)
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise UploadError(f"the XML could not be read: {exc}") from None


def detect(data: bytes) -> str:
    if not data.strip():
        raise UploadError("the file is empty")
    if data.lstrip()[:1] in (b"{", b"["):
        try:
            obj = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise UploadError("the JSON could not be read") from None
        if isinstance(obj, dict) and "site" in obj:
            return "zap_json"
        raise UploadError("this JSON is not a ZAP report (no 'site' list)")
    tag = _xml_root(data).tag.lower()
    if tag == "owaspzapreport":
        return "zap_xml"
    if tag == "issues":
        return "burp_issues"
    if tag == "items":
        return "burp_items"
    raise UploadError("unrecognised report: expected a ZAP JSON/XML report or a Burp XML export")


def _zap_xml_to_dict(root: ET.Element) -> dict:
    sites = []
    for s in root.findall("site"):
        alerts = []
        for a in s.findall("./alerts/alertitem"):
            t = lambda n: (a.findtext(n) or "")  # noqa: E731
            insts = [{"uri": i.findtext("uri") or "", "method": i.findtext("method") or "GET", "param": i.findtext("param") or "",
                      "attack": i.findtext("attack") or "", "evidence": i.findtext("evidence") or "",
                      "otherinfo": i.findtext("otherinfo") or ""} for i in a.findall("./instances/instance")]
            alerts.append({"pluginid": t("pluginid"), "alert": t("alert") or t("name"), "riskcode": t("riskcode"),
                           "confidence": t("confidence"), "cweid": t("cweid"), "desc": t("desc"), "instances": insts})
        sites.append({"alerts": alerts})
    return {"site": sites}


def _b64(el: ET.Element | None) -> str:
    if el is None or not el.text:
        return ""
    if el.get("base64") == "true":
        try:
            return base64.b64decode(el.text).decode("utf-8", errors="replace")
        except ValueError:
            return ""
    return el.text


_SEV = {"high": "High", "medium": "Medium", "low": "Low", "information": "Informational", "informational": "Informational"}
_CONF = {"certain": "High", "firm": "Medium", "tentative": "Low"}


def _burp_issues(root: ET.Element) -> list[Finding]:
    out = []
    for n, it in enumerate(root.findall("issue")):
        t = lambda name: (it.findtext(name) or "").strip()  # noqa: E731
        host, path = t("host"), t("path")
        url = f"{host.rstrip('/')}{path}" if host else path
        cwe = re.search(r"CWE-(\d+)", it.findtext("vulnerabilityClassifications") or "")
        rr = it.find("requestresponses/requestresponse")
        req = _b64(rr.find("request")) if rr is not None else ""
        resp = _b64(rr.find("response")) if rr is not None else ""
        method = (req.split(" ", 1)[0] if req else "GET")[:10] or "GET"
        method = method if method.isalpha() else "GET"
        head, _, body = resp.partition("\r\n\r\n") if "\r\n\r\n" in resp else resp.partition("\n\n")
        detail = _strip(it.findtext("issueDetail") or "")
        key = f"{t('type')}|{url}|{t('location')}|{n}".encode()
        out.append(Finding(
            id=f"burp-{t('type') or 'x'}-{hashlib.sha1(key, usedforsecurity=False).hexdigest()[:10]}", source=SourceTool.BURP, name=t("name"),
            description=_strip(it.findtext("issueBackground") or "") or detail, url=url, method=method,
            parameter=(re.search(r"\[([^\]\s]+) (?:parameter|body parameter|cookie|header)\]", t("location")) or [None, ""])[1],
            cwe=int(cwe.group(1)) if cwe else None, scanner_risk=_SEV.get(t("severity").lower()),
            scanner_confidence=_CONF.get(t("confidence").lower()), plugin_id=t("type") or None,
            evidence=number_evidence([("request_line", f"{method} {url}"), ("response_headers", head[:800]),
                                      ("response_body_excerpt", excerpt_around(body, detail[:40])),
                                      ("scanner_evidence", detail[:500])])))
    return out


def parse_upload(data: bytes) -> tuple[str, list[Finding]]:
    """Return (kind, findings). Raises UploadError for anything unacceptable."""
    if len(data) > MAX_BYTES:
        raise UploadError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    kind = detect(data)
    try:
        if kind == "zap_json":
            found = zap.parse_report(json.loads(data))
        elif kind == "zap_xml":
            found = zap.parse_report(_zap_xml_to_dict(_xml_root(data)))
        elif kind == "burp_issues":
            found = _burp_issues(_xml_root(data))
        else:
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "items.xml"
                p.write_bytes(data)
                found, _verif = burp.load_saved_items(p)
    except UploadError:
        raise
    except Exception as exc:  # noqa: BLE001 - malformed content must become a clean refusal
        raise UploadError(f"the report structure could not be understood ({type(exc).__name__})") from None
    if len(found) > MAX_FINDINGS:
        raise UploadError(f"more than {MAX_FINDINGS} findings; split the report")
    return kind, found
