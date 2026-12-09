"""Import Burp Suite saved items (FR2).

Burp Community cannot export scanner issues, so Burp supplies the requests and
responses you save during manual testing: select items in Proxy history or
Repeater, right-click, "Save items", and keep "Base64-encode requests and
responses" ticked.

Before saving, put a note in each item's Comment column (Proxy history) using
`key=value` pairs separated by `;`:

    name=SQL Injection; cwe=89; param=q; evidence=SQLITE_ERROR
    link=zap-40018-1a2b3c4d5e

- An item WITH `link=<finding id>` is verification evidence for that existing
  finding (what you saw in Repeater). It is stored with the label record and
  is NOT shown to the model, so the model cannot read the answer.
- An item WITHOUT `link` becomes a new manual finding (source "burp"), used to
  make up a shortfall of genuine findings (proposal 8.1).

A comment with no `=` is taken as the finding name.
"""

from __future__ import annotations

import base64
import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from triage.schema import Finding, SourceTool, excerpt_around, number_evidence

HEADER_CHARS = 800


@dataclass
class BurpItem:
    url: str
    method: str
    request: str
    response: str
    status: str
    comment: str


@dataclass
class VerificationItem:
    """A saved Burp item linked to an existing finding (labelling evidence)."""

    finding_id: str
    url: str
    method: str
    request: str
    response: str
    status: str
    note: str


def _text(item: ET.Element, tag: str) -> str:
    el = item.find(tag)
    return (el.text or "") if el is not None else ""


def _payload(item: ET.Element, tag: str) -> str:
    el = item.find(tag)
    if el is None or el.text is None:
        return ""
    raw = el.text
    if el.get("base64") == "true":
        return base64.b64decode(raw).decode("utf-8", errors="replace")
    return raw


def read_items(path: str | Path) -> list[BurpItem]:
    root = ET.parse(path).getroot()
    return [
        BurpItem(
            url=_text(it, "url"),
            method=_text(it, "method") or "GET",
            request=_payload(it, "request"),
            response=_payload(it, "response"),
            status=_text(it, "status"),
            comment=_text(it, "comment").strip(),
        )
        for it in root.findall("item")
    ]


def parse_comment(comment: str) -> dict[str, str]:
    if "=" not in comment:
        return {"name": comment} if comment else {}
    out: dict[str, str] = {}
    for part in comment.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def split_http(message: str) -> tuple[str, str]:
    """Split a raw HTTP message into (head, body) at the first blank line."""
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in message:
            head, body = message.split(sep, 1)
            return head, body
    return message, ""


def _guess_param(url: str) -> str:
    """First query parameter name, used only when the comment gives none."""
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return pairs[0][0] if pairs else ""


def item_to_finding(item: BurpItem, meta: dict[str, str]) -> Finding:
    req_head, req_body = split_http(item.request)
    resp_head, resp_body = split_http(item.response)
    needle = meta.get("evidence", "")
    request_line = req_head.splitlines()[0] if req_head else f"{item.method} {item.url}"
    cwe_raw = re.sub(r"\D", "", meta.get("cwe", ""))
    key = f"{item.method}|{item.url}|{meta.get('name', '')}".encode()
    return Finding(
        id=f"burp-{hashlib.sha1(key, usedforsecurity=False).hexdigest()[:10]}",
        source=SourceTool.BURP,
        name=meta.get("name") or "Manual finding",
        description=meta.get("desc", ""),
        url=item.url,
        method=item.method,
        parameter=meta.get("param", _guess_param(item.url)),
        cwe=int(cwe_raw) if cwe_raw else None,
        evidence=number_evidence(
            [
                ("request_line", request_line),
                ("request_headers", "\n".join(req_head.splitlines()[1:])[:HEADER_CHARS]),
                ("request_body", excerpt_around(req_body, meta.get("attack", ""))),
                ("response_headers", resp_head[:HEADER_CHARS]),
                ("response_body_excerpt", excerpt_around(resp_body, needle)),
                ("parameter", meta.get("param", "")),
                ("scanner_evidence", needle),
            ]
        ),
    )


def load_saved_items(path: str | Path) -> tuple[list[Finding], list[VerificationItem]]:
    """Return (new manual findings, verification items linked to existing findings)."""
    findings: list[Finding] = []
    verifications: list[VerificationItem] = []
    for item in read_items(path):
        meta = parse_comment(item.comment)
        if "link" in meta:
            verifications.append(
                VerificationItem(
                    finding_id=meta["link"], url=item.url, method=item.method,
                    request=item.request, response=item.response, status=item.status,
                    note=meta.get("note", item.comment),
                )
            )
        else:
            findings.append(item_to_finding(item, meta))
    return findings, verifications
