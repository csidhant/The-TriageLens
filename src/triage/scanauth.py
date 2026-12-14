"""Login settings for authenticated scans: check them, keep the secret part encrypted, and set ZAP up with them.

Four methods (what the target's login looks like):

  form     an HTML login form posted as application/x-www-form-urlencoded. ZAP posts the form itself, watches
           for the logged-in / logged-out text and logs in again when the session drops.
  json     the same for a login API that takes a JSON body (for example {"email": ..., "password": ...}).
  basic    HTTP Basic authentication (the browser's own username/password box).
  header   a header that every request to the target carries, such as `Authorization: Bearer <token>` or
           `Cookie: session=...`, copied from a browser where you are already signed in. Use it for sites whose
           session lives in a header ZAP cannot capture by itself (single-page apps such as Juice Shop).

What is secret: the password (form, json, basic) and the header value (header). They are encrypted with
Fernet under a key derived (HKDF-SHA256) from TRIAGE_TOTP_KEY in the secrets file, stored in
scan_credentials, and decrypted only inside the scan thread. They are never shown on a page, never written to
the scan log, the audit log or a report, and a job's row is deleted as soon as the job ends (a schedule keeps
its copy until the schedule is deleted). Everything else (login URL, field names, username, indicator text)
is shown on the scan page so a reviewer can see how the scan logged in.

The login URL must be on the scan target's origin, so a scan can never be told to post credentials elsewhere,
and a header rule only applies to URLs on the target origin.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlencode

from triage import scanguard, secretstore

METHODS = {"none": "No login", "form": "Login form (HTML)", "json": "Login API (JSON body)",
           "basic": "HTTP Basic authentication", "header": "Session header or cookie (copied from a browser)"}
_FIELD = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,60}$")
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,60}$")
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "expect"}
_HKDF_INFO = b"triagelens scan credentials v1"
# ZAP refreshes an anti-CSRF token by replacing its old value as text, so the placeholder must not occur
# anywhere else in the login body (the first build used "token", which also rewrote the name "user_token").
CSRF_PLACEHOLDER = "zzTLcsrfPlaceholder0"


class CredentialError(ValueError):
    """The login settings are not usable; the message is safe to show (it never contains a secret)."""


@dataclass(frozen=True)
class Credential:
    method: str
    config: dict = field(default_factory=dict)      # not secret: shown on the scan page
    secret: str = ""                                # password or header value; never displayed or logged

    def describe(self) -> str:
        c = self.config
        if self.method in ("form", "json"):
            return (f"{METHODS[self.method]}: {c['login_url']}, fields {c['username_field']} / {c['password_field']}, "
                    f"user {c['username']}" + (f", logged-in text {c['logged_in']!r}" if c.get("logged_in") else ""))
        if self.method == "basic":
            return f"{METHODS['basic']}: user {c['username']}"
        if self.method == "header":
            return f"{METHODS['header']}: {c['header_name']} (value hidden)"
        return METHODS.get(self.method, self.method)

    def redact(self, text: str) -> str:
        """Text with the secret removed (for anything that might echo it: an error message, a login request that
        ZAP attached to an alert as evidence, the saved ZAP report)."""
        text = str(text)
        if not self.secret:
            return text
        from urllib.parse import quote
        forms = {self.secret, urlencode({"x": self.secret})[2:], quote(self.secret, safe=""), json.dumps(self.secret)[1:-1]}
        if self.method == "header" and " " in self.secret:          # "Bearer <token>": the token alone too
            forms.add(self.secret.split(" ", 1)[1])
        if self.method == "basic":                                    # Authorization: Basic base64(user:password)
            forms.add(base64.b64encode(f"{self.config.get('username', '')}:{self.secret}".encode()).decode())
        # Field values first, whatever their length: password=..., "password": "..." (SR-15)
        pf = self.config.get("password_field")
        if pf:
            text = re.sub(r"(?<![A-Za-z0-9_])(" + re.escape(pf) + r"=)[^&\s\"']*", r"\1[hidden]", text)
            text = re.sub(r'("' + re.escape(pf) + r'"\s*:\s*")(?:[^"\\]|\\.)*(")', r"\1[hidden]\2", text)
        for enc in sorted(forms, key=len, reverse=True):
            if len(enc) >= 4 or (enc and not enc.isalnum()):
                text = text.replace(enc, "[hidden]")
            elif enc:                                                 # very short: only as a whole word
                text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(enc) + r"(?![A-Za-z0-9])", "[hidden]", text)
        return text

    def redact_obj(self, obj):
        """The same for every string inside a JSON-like value (dicts, lists)."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj


def _one_line(v: str, name: str, n: int, required: bool = True) -> str:
    v = (v or "").strip()
    if required and not v:
        raise CredentialError(f"{name} is needed for this login method")
    if len(v) > n or any(c in v for c in "\r\n\x00"):
        raise CredentialError(f"{name} is too long or contains a line break")
    return v


def build(origin: str, method: str, *, login_url: str = "", username_field: str = "", password_field: str = "",
          username: str = "", password: str = "", logged_in: str = "", logged_out: str = "", csrf_field: str = "",
          header_name: str = "", header_value: str = "", extra_fields: str = "") -> Credential | None:
    """Check the login settings sent with a scan. Returns None for "no login"."""
    method = method or "none"
    if method == "none":
        return None
    if method not in METHODS:
        raise CredentialError("unknown login method")
    if method in ("form", "json"):
        login_url = _one_line(login_url, "Login URL", 300)
        if "://" not in login_url:
            login_url = origin.rstrip("/") + "/" + login_url.lstrip("/")
        if not scanguard.in_scope(login_url, origin):
            raise CredentialError("the login URL must be on the scan target's own address")
        uf = _one_line(username_field, "Username field name", 60)
        pf = _one_line(password_field, "Password field name", 60)
        for name, v in (("Username field name", uf), ("Password field name", pf)):
            if not _FIELD.match(v):
                raise CredentialError(f"{name}: letters, digits and _ . - [ ] only")
        csrf = _one_line(csrf_field, "Anti-CSRF field name", 60, required=False)
        if csrf and not _FIELD.match(csrf):
            raise CredentialError("Anti-CSRF field name: letters, digits and _ . - [ ] only")
        extra = []
        for part in [x.strip() for x in (extra_fields or "").split("&") if x.strip()][:10]:
            k, eq, v = part.partition("=")
            if not eq or not _FIELD.match(k.strip()) or len(v) > 100 or any(c in v for c in "\r\n&{}"):
                raise CredentialError("Extra form fields: give name=value pairs joined by &, for example Login=Login")
            extra.append([k.strip(), v.strip()])
        if extra and method == "json":
            raise CredentialError("Extra form fields are for HTML forms only")
        cfg = {"login_url": login_url, "username_field": uf, "password_field": pf, "extra_fields": extra,
               "username": _one_line(username, "Username", 200),
               "logged_in": _one_line(logged_in, "Logged-in text", 200, required=False),
               "logged_out": _one_line(logged_out, "Logged-out text", 200, required=False), "csrf_field": csrf}
        if not cfg["logged_in"] and not cfg["logged_out"]:
            raise CredentialError("give a logged-in text (for example 'Logout') or a logged-out text (for example "
                                  "'Login'), so ZAP can tell whether it is signed in")
        return Credential(method, cfg, _one_line(password, "Password", 500))
    if method == "basic":
        return Credential(method, {"username": _one_line(username, "Username", 200)}, _one_line(password, "Password", 500))
    hn = _one_line(header_name, "Header name", 60)
    if not _HEADER.match(hn) or hn.lower() in FORBIDDEN_HEADERS:
        raise CredentialError("Header name: a normal request header such as Authorization or Cookie")
    return Credential("header", {"header_name": hn}, _one_line(header_value, "Header value", 4000))


# ---- storage --------------------------------------------------------------------------------------


def _fernet():
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    root = secretstore.get("TRIAGE_TOTP_KEY")
    if not root:
        raise secretstore.SecretsError("TRIAGE_TOTP_KEY is not set: run `triage secrets-init` to create the secrets file")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(root.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def save(conn: sqlite3.Connection, kind: str, ref_id: int, cred: Credential) -> None:
    sealed = _fernet().encrypt(cred.secret.encode()).decode()
    conn.execute("INSERT OR REPLACE INTO scan_credentials (kind, ref_id, method, config_json, secret, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?)", (kind, ref_id, cred.method, json.dumps(cred.config), sealed,
                                               datetime.now(timezone.utc).isoformat(timespec="seconds")))
    conn.commit()


def load(conn: sqlite3.Connection, kind: str, ref_id: int) -> Credential | None:
    row = conn.execute("SELECT * FROM scan_credentials WHERE kind = ? AND ref_id = ?", (kind, ref_id)).fetchone()
    if row is None:
        return None
    from cryptography.fernet import InvalidToken
    try:
        secret = _fernet().decrypt(row["secret"].encode()).decode()
    except InvalidToken:
        raise CredentialError("the stored login cannot be decrypted (the key in the secrets file changed)") from None
    return Credential(row["method"], json.loads(row["config_json"]), secret)


def public_info(conn: sqlite3.Connection, kind: str, ref_id: int) -> dict | None:
    """Method and non-secret settings only (for pages); never decrypts."""
    row = conn.execute("SELECT method, config_json FROM scan_credentials WHERE kind = ? AND ref_id = ?",
                       (kind, ref_id)).fetchone()
    return None if row is None else {"method": row["method"], **json.loads(row["config_json"])}


def delete(conn: sqlite3.Connection, kind: str, ref_id: int) -> None:
    conn.execute("DELETE FROM scan_credentials WHERE kind = ? AND ref_id = ?", (kind, ref_id))
    conn.commit()


def copy(conn: sqlite3.Connection, src: tuple[str, int], dst: tuple[str, int]) -> bool:
    cur = conn.execute("INSERT OR REPLACE INTO scan_credentials (kind, ref_id, method, config_json, secret, created_at) "
                       "SELECT ?, ?, method, config_json, secret, created_at FROM scan_credentials WHERE kind = ? AND ref_id = ?",
                       (dst[0], dst[1], src[0], src[1]))
    conn.commit()
    return cur.rowcount > 0


# ---- ZAP set-up -----------------------------------------------------------------------------------


def configure_zap(zap, cred: Credential, origin: str, ctx_name: str, ctx_id: str) -> dict:
    """Set ZAP's context up to log in. Returns what `ZapEngine` needs: user_id (or None), header rule name.

    Raises CredentialError with a redacted message if ZAP refuses a setting."""
    out = {"user_id": None, "rule": None, "forced": False}
    try:
        if cred.method == "header":
            rule = f"triagelens-{ctx_name}"
            zap.add_header_rule(rule, cred.config["header_name"], cred.secret, "^" + scanguard.origin_regex(origin) + "(/.*)?$")
            out["rule"] = rule
            return out
        c = cred.config
        if cred.method == "form":
            data = f"{c['username_field']}={{%username%}}&{c['password_field']}={{%password%}}"
            for k, v in c.get("extra_fields") or []:
                data += "&" + urlencode({k: v})
            if c.get("csrf_field"):
                # ZAP refreshes an anti-CSRF token only if the field is already in the login body: it fetches the
                # login page (loginPageUrl) and replaces this placeholder with the page's current token.
                data += "&" + urlencode({c["csrf_field"]: CSRF_PLACEHOLDER})
            zap.set_auth_method(ctx_id, "formBasedAuthentication",
                                urlencode({"loginUrl": c["login_url"], "loginRequestData": data, "loginPageUrl": c["login_url"]}))
            if c.get("csrf_field"):
                zap.add_csrf_token_name(c["csrf_field"])
        elif cred.method == "json":
            data = json.dumps({c["username_field"]: "{%username%}", c["password_field"]: "{%password%}"})
            zap.set_auth_method(ctx_id, "jsonBasedAuthentication",
                                urlencode({"loginUrl": c["login_url"], "loginRequestData": data, "loginPageUrl": c["login_url"]}))
        elif cred.method == "basic":
            host, port = scanguard._host_port(origin)  # noqa: SLF001
            zap.set_auth_method(ctx_id, "httpAuthentication", urlencode({"hostname": host, "realm": "", "port": port}))
        if cred.method in ("form", "json"):
            if c.get("logged_in"):
                zap.set_logged_in_indicator(ctx_id, re.escape(c["logged_in"]))
            if c.get("logged_out"):
                zap.set_logged_out_indicator(ctx_id, re.escape(c["logged_out"]))
        uid = zap.new_user(ctx_id, "triagelens-scan-user")
        zap.set_user_credentials(ctx_id, uid, urlencode({"username": c["username"], "password": cred.secret}))
        zap.enable_user(ctx_id, uid)
        zap.set_forced_user(ctx_id, uid)
        out.update(user_id=uid, forced=True)
        return out
    except Exception as exc:  # noqa: BLE001 - never let a secret reach the log through an error text
        raise CredentialError(f"ZAP refused the login settings: {cred.redact(exc)[:300]}") from None


def remove_stale(zap) -> int:
    """Before each job: take out header rules and forced-user mode that a crashed earlier job left in ZAP (SR-13).
    A new ZAP session clears contexts and users, but not replacer rules or the forced-user switch."""
    n = 0
    try:
        for d in zap.header_rules():
            if d.startswith("triagelens-"):
                zap.remove_header_rule(d)
                n += 1
        zap.disable_forced_user()
    except AttributeError:
        return 0                # a test double without these calls
    return n


def unconfigure_zap(zap, state: dict, ctx_name: str) -> None:
    """Remove everything `configure_zap` added (the header rule holds the secret in clear inside ZAP)."""
    if state.get("rule"):
        zap.remove_header_rule(state["rule"])
    if state.get("forced"):
        zap.disable_forced_user()
    if state.get("user_id") is not None:
        zap.remove_context(ctx_name)
