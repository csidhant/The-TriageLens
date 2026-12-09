"""The unified finding format for dashboard scans (Module 3).

Every engine returns `ScanFinding`s with the same fields: name, category, URL, parameter, severity,
confidence, evidence (request and response excerpt), detection method (engine and rule ID),
remediation, CWE, OWASP Top 10, CVE and the category's mode.

These records live in data/scans.db (table scan_findings). They are kept apart from the study's
`schema.Finding`, which feeds the frozen prompt v1.0 and must not change.
"""

from __future__ import annotations

import html
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, field

from triage import normalise, scancats

SEVERITIES = normalise.SEVERITIES
CONFIDENCES = normalise.CONFIDENCES
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_TAGS = re.compile(r"<[^>]+>")
EXCERPT = 1500

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, engine TEXT NOT NULL, rule_id TEXT NOT NULL,
  name TEXT NOT NULL, category TEXT NOT NULL, mode TEXT NOT NULL, url TEXT NOT NULL, param TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL, confidence TEXT NOT NULL, evidence_request TEXT NOT NULL DEFAULT '',
  evidence_response TEXT NOT NULL DEFAULT '', evidence_match TEXT NOT NULL DEFAULT '', remediation TEXT NOT NULL DEFAULT '',
  cwe TEXT NOT NULL DEFAULT '[]', owasp_top10 TEXT NOT NULL DEFAULT '[]', wstg TEXT NOT NULL DEFAULT '[]',
  cve TEXT NOT NULL DEFAULT '[]'
)"""


@dataclass
class ScanFinding:
    engine: str                     # zap | builtin | zap-import | burp-import | study-zap | study-burp
    rule_id: str                    # ZAP rule ID or built-in check name
    name: str
    category: str                   # categories.yaml key, or "other"
    url: str
    severity: str
    confidence: str
    param: str = ""
    evidence_request: str = ""
    evidence_response: str = ""
    evidence_match: str = ""        # the exact text the rule matched, if any
    remediation: str = ""
    cwe: list[int] = field(default_factory=list)
    owasp_top10: list[str] = field(default_factory=list)
    wstg: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    mode: str = "partial"
    ref: str = ""                   # id of the source record (study finding id, upload finding id); for links
    http_method: str = "GET"
    tool_false_positive: bool = False   # the tool itself marked it "False Positive" (ZAP confidence 0)

    @property
    def method(self) -> str:
        return f"{self.engine}:{self.rule_id}"


def plain(text: str) -> str:
    """ZAP's HTML description/solution text as plain text."""
    return " ".join(html.unescape(_TAGS.sub(" ", text or "")).split())


def classify(cat_key: str | None) -> scancats.Category | None:
    return scancats.load().get(cat_key) if cat_key else None


def fill_from_category(f: ScanFinding, cat: scancats.Category | None) -> ScanFinding:
    """Category, mode, Top 10 and WSTG from categories.yaml; CWE and remediation when the engine gave none."""
    if cat is None:
        f.category, f.mode = "other", "partial"
        return f
    f.category, f.mode = cat.key, cat.mode
    f.owasp_top10 = list(cat.top10)
    f.wstg = list(cat.wstg)
    if not f.cwe:
        f.cwe = list(cat.cwe)
    if not f.remediation:
        f.remediation = cat.remediation
    return f


_SECRET_HEADERS = re.compile(r"^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token)\s*:\s*(.*)$", re.I | re.M)


def redact_headers(text: str) -> str:
    """Keep header names and cookie attributes, drop secret values (session tokens must not be stored)."""
    def one(m: re.Match) -> str:
        name, value = m.group(1), m.group(2)
        if name.lower() == "set-cookie":
            first, _, attrs = value.partition(";")
            cname = first.split("=", 1)[0].strip()
            return f"{name}: {cname}=[redacted]" + (f";{attrs}" if attrs else "")
        if name.lower() == "cookie":
            names = [p.split("=", 1)[0].strip() for p in value.split(";") if p.strip()]
            return f"{name}: " + "; ".join(f"{n}=[redacted]" for n in names)
        return f"{name}: [redacted]"
    return _SECRET_HEADERS.sub(one, text or "")


def excerpt(headers: str, body: str = "", match: str = "", limit: int = EXCERPT) -> str:
    """Headers (redacted) plus the part of the body around `match` (or its start)."""
    head = redact_headers((headers or "").replace("\r\n", "\n").strip())
    body = body or ""
    if match and match in body:
        i = body.index(match)
        start = max(0, i - 300)
        piece = ("…" if start else "") + body[start:i + len(match) + 300] + ("…" if i + len(match) + 300 < len(body) else "")
    else:
        piece = body[:600] + ("…" if len(body) > 600 else "")
    text = head + ("\n\n" + piece if piece.strip() else "")
    return text[:limit]


def from_zap_alert(a: dict, message: dict | None = None) -> ScanFinding:
    """One ZAP alert (alert/view/alerts shape) with its HTTP message, if fetched."""
    rid = str(a.get("pluginId") or a.get("pluginid") or "")
    cat = scancats.by_zap_rule().get(int(rid)) if rid.isdigit() else None
    risk = normalise.severity(a.get("risk") or a.get("riskcode")) or "Info"
    conf = normalise.confidence(a.get("confidence")) or "Low"
    fp = normalise.tool_says_false_positive(a.get("confidence"))
    cwe = str(a.get("cweid") or "")
    text = " ".join(str(a.get(k) or "") for k in ("reference", "other", "otherinfo", "description", "desc"))
    tags = a.get("tags") or {}
    text += " " + " ".join(f"{k} {v}" for k, v in (tags.items() if isinstance(tags, dict) else []))
    m = message or {}
    match = str(a.get("evidence") or "")
    f = ScanFinding("zap", rid, str(a.get("alert") or a.get("name") or "ZAP alert"), "other", str(a.get("url") or ""),
                    risk, conf, param=str(a.get("param") or ""),
                    evidence_request=excerpt(m.get("requestHeader", ""), m.get("requestBody", "")),
                    evidence_response=excerpt(m.get("responseHeader", ""), m.get("responseBody", ""), match),
                    evidence_match=match[:500], remediation=plain(str(a.get("solution") or "")),
                    cwe=[int(cwe)] if cwe.isdigit() and int(cwe) > 0 else [],
                    cve=sorted(set(_CVE.findall(text))), tool_false_positive=fp)
    return fill_from_category(f, cat)


def from_finding(f, engine: str) -> ScanFinding:
    """A parsed report finding (schema.Finding: uploads, the study register) in the unified format.

    `engine` is zap-import or burp-import for uploads, study-zap or study-burp for the register (read only).
    Severity and confidence go onto the common scale; a missing CWE is looked up from the name.
    """
    ev = {e.kind: e.text for e in f.evidence}
    request = "\n".join(x for x in (ev.get("request_line", ""), ev.get("request_headers", ""), ev.get("request_body", "")) if x)
    response = "\n\n".join(x for x in (ev.get("response_headers", ""), ev.get("response_body_excerpt", "")) if x)
    cwe = f.cwe or normalise.cwe_for_name(f.name)
    zap_rule = f.plugin_id if f.source.value == "zap" else None
    cat = scancats.load().get(normalise.category_for(f.name, cwe, zap_rule))
    out = ScanFinding(engine, f.plugin_id or "", f.name, "other", f.url,
                      normalise.severity(f.scanner_risk) or "Info", normalise.confidence(f.scanner_confidence) or "",
                      param=f.parameter, evidence_request=redact_headers(request)[:EXCERPT],
                      evidence_response=redact_headers(response)[:EXCERPT],
                      evidence_match=(ev.get("scanner_evidence") or "")[:500], remediation="",
                      cwe=[cwe] if cwe else [], ref=f.id, http_method=f.method or "GET")
    fill_from_category(out, cat)
    out.tool_false_positive = normalise.tool_says_false_positive(f.scanner_confidence)
    return out


def from_row(r) -> ScanFinding:
    """A stored scan_findings row back into a ScanFinding."""
    return ScanFinding(r["engine"], r["rule_id"], r["name"], r["category"], r["url"], r["severity"], r["confidence"],
                       param=r["param"], evidence_request=r["evidence_request"], evidence_response=r["evidence_response"],
                       evidence_match=r["evidence_match"], remediation=r["remediation"], cwe=json.loads(r["cwe"]),
                       owasp_top10=json.loads(r["owasp_top10"]), wstg=json.loads(r["wstg"]), cve=json.loads(r["cve"]),
                       mode=r["mode"], ref=str(r["id"]))


# ---- storage --------------------------------------------------------------------------------------


def save(conn: sqlite3.Connection, job_id: int, findings: list[ScanFinding]) -> None:
    for f in findings:
        d = asdict(f)
        conn.execute(
            "INSERT INTO scan_findings (job_id, engine, rule_id, name, category, mode, url, param, severity, confidence, "
            "evidence_request, evidence_response, evidence_match, remediation, cwe, owasp_top10, wstg, cve) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (job_id, f.engine, f.rule_id, f.name[:300], f.category, f.mode, f.url[:2000], f.param[:300], f.severity,
             f.confidence, f.evidence_request, f.evidence_response, f.evidence_match, f.remediation[:2000],
             json.dumps(d["cwe"]), json.dumps(d["owasp_top10"]), json.dumps(d["wstg"]), json.dumps(d["cve"])))
    conn.commit()


def for_job(conn: sqlite3.Connection, job_id: int) -> list[sqlite3.Row]:
    order = "CASE severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 WHEN 'Low' THEN 2 ELSE 3 END"
    return conn.execute(f"SELECT * FROM scan_findings WHERE job_id = ? ORDER BY {order}, category, name, id", (job_id,)).fetchall()


def to_json(rows) -> list[dict]:
    out = []
    for r in rows:
        d = dict(r)
        for k in ("cwe", "owasp_top10", "wstg", "cve"):
            d[k] = json.loads(d[k])
        d["method"] = f"{d['engine']}:{d['rule_id']}"
        out.append(d)
    return out
