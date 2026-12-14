"""The one input layer of the dashboard (Module 10): every form field, query argument and upload passes
through a pydantic model here before a route sees it.

Routes call `form(Model)`, `query(Model)` or `files(Model)`; nothing else in `triage.web` reads
`request.form`, `request.args` or `request.files` (tests/test_module10.py checks the source). A value that
breaks a hard rule (a target id that is not a number, an over-long password) is a 400. Soft fields keep the
dashboard's earlier behaviour: text is cut to a length limit, and a choice outside its list falls back to the
default, so a stale link still opens a page.

Business rules (is this target approved, is this user an admin, may this profile run) stay in the routes and
the modules they call; this layer only makes sure what arrives has the right shape and size.
"""
from __future__ import annotations

import typing
from typing import Annotated, Any

from flask import abort, request
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints, ValidationError


def _clip(n: int, strip: bool = False, lower: bool = False, keep_none: bool = False):
    def f(v):
        if v is None:
            return None if keep_none else ""
        s = str(v)
        s = s.strip() if strip else s
        s = s.lower() if lower else s
        return s[:n]
    return BeforeValidator(f)


def Text(n: int, *, strip: bool = False, lower: bool = False):            # noqa: N802 (a type factory)
    """A string cut to `n` characters; missing means ""."""
    return Annotated[str, _clip(n, strip, lower)]


def OptText(n: int):                                                         # noqa: N802
    """A string cut to `n` characters; missing stays None (the route can tell "absent" from "empty")."""
    return Annotated[typing.Optional[str], _clip(n, keep_none=True)]


def Choice(options: tuple[str, ...], default: str = ""):                    # noqa: N802
    """One of `options`; anything else becomes `default`."""
    return Annotated[str, BeforeValidator(lambda v: v if v in options else default)]


def Strict(max_len: int, pattern: str | None = None):                      # noqa: N802
    """A string that must fit; otherwise the request is refused with 400."""
    return Annotated[str, StringConstraints(max_length=max_len, pattern=pattern)]


def _opt_int(v):
    s = str(v or "").strip()
    return int(s) if s.isdigit() and len(s) <= 9 else None


OptInt = Annotated[typing.Optional[int], BeforeValidator(_opt_int)]


class Form(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)

    def raw(self) -> dict[str, Any]:
        """Fields by their form/query names, for code that takes a mapping."""
        return self.model_dump(by_alias=True)


# ---- sign-in and account ----------------------------------------------------------------------

class Csrf(Form):
    csrf: Text(200) = ""


def _local_path(v):
    """A path on this dashboard ("/scans"), or "" for anything else (other sites, "//host", schemes)."""
    s = str(v or "")[:200]
    return s if s.startswith("/") and not s.startswith("//") and "\\" not in s and ":" not in s.split("?")[0] else ""


class ThemeChoice(Csrf):
    theme: Choice(("system", "light", "dark"), "system") = "system"
    next: Annotated[str, BeforeValidator(_local_path)] = ""


class Login(Form):
    username: Text(60) = ""
    password: Text(200) = ""


class Code(Form):
    code: Text(10) = ""


class PasswordChange(Form):
    current: Strict(1024) = ""
    new: Strict(1024) = ""
    again: Strict(1024) = ""


# ---- study pages (read-only) ------------------------------------------------------------------

class FindingsQuery(Form):
    label: Choice(("genuine", "false_positive")) = ""
    agree: Choice(("B", "C")) = ""
    q: Text(60, strip=True, lower=True) = ""


class TriageQuery(Form):
    src: Choice(("B", "C", "D"), "C") = "C"
    level: Text(60) = ""
    fmt: Choice(("md", "csv", "html"), "md") = "md"


class CompareQuery(Form):
    mode: Text(20) = ""
    a: Text(30) = ""
    b: Text(30) = ""

    def link_args(self) -> dict[str, str]:
        return {k: v for k, v in (("mode", self.mode), ("a", self.a), ("b", self.b)) if v}


class AccuracyQuery(Form):
    det: Text(10) = "C"


class EvaluationQuery(Form):
    group: OptInt = None


class EvaluationRun(Form):
    spec: Text(80) = ""


class KnowledgeQuery(Form):
    q: Text(200, strip=True) = ""
    cat: Text(60) = ""


# ---- scans, targets, findings -----------------------------------------------------------------

class HistoryQuery(Form):
    """Raw history filters, bounded here; scanhistory.parse checks their meaning and says what it ignored."""
    q: Text(100) = ""
    state: Text(20) = ""
    severity: Text(20) = ""
    engine: Text(20) = ""
    target: Text(100) = ""
    user: Text(40) = ""
    date_from: Text(10) = Field("", alias="from")
    date_to: Text(10) = Field("", alias="to")
    page: Text(5) = ""


class ScanStart(Form):
    profile: Text(60) = ""
    categories: list[Text(41)] = Field(default_factory=list)
    target_id: Annotated[str, BeforeValidator(lambda v: str(v or "").strip()),
                         StringConstraints(max_length=9, pattern=r"^\d*$")] = ""
    target: Text(300) = ""
    confirm: Text(5) = ""
    # login (scanauth checks the meaning; secrets are refused with 400 when too long, never cut)
    login_method: Choice(("none", "form", "json", "basic", "header"), "none") = "none"
    login_url: Text(300) = ""
    username_field: Text(60) = ""
    password_field: Text(60) = ""
    login_username: Text(200) = ""
    login_password: Strict(500) = ""
    logged_in: Text(200) = ""
    logged_out: Text(200) = ""
    csrf_field: Text(60) = ""
    extra_fields: Text(1200) = ""
    header_name: Text(60) = ""
    header_value: Strict(4000) = ""
    excludes: Text(2200) = ""
    repeat: Choice(("none", "daily", "weekly", "monthly"), "none") = "none"
    first_run: Text(16) = ""

    def chosen_categories(self) -> list[str]:
        return self.categories[:20]

    def login_kwargs(self) -> dict:
        return {"login_url": self.login_url, "username_field": self.username_field, "password_field": self.password_field,
                "username": self.login_username, "password": self.login_password, "logged_in": self.logged_in,
                "logged_out": self.logged_out, "csrf_field": self.csrf_field, "header_name": self.header_name,
                "header_value": self.header_value, "extra_fields": self.extra_fields}


class ScanAnalyse(Form):
    finding: Text(12) = ""


class Verify(Form):
    action: Text(20) = ""
    note: Text(4000) = ""


class ReportQuery(Form):
    fmt: Choice(("md", "html", "json", "sarif", "pdf", "exec_pdf", "csv"), "md") = "md"


SCAN_TABS = ("overview", "issues", "ai", "reports", "tech", "details")


class ScanView(Form):
    tab: Choice(SCAN_TABS, "overview") = "overview"


class ScanNewQuery(Form):
    """Preselects the new-scan form (links from Targets, "Scan again", and a refused attempt)."""
    target_id: OptInt = None
    target: Text(300) = ""
    profile: Text(60) = ""


class ComplianceQuery(Form):
    std: Text(60) = ""
    fmt: Choice(("html", "pdf", "csv", "json"), "html") = "html"


class RetestQuery(Form):
    a: Text(30) = ""
    b: Text(30) = ""
    fmt: Choice(("pdf", "csv", "json"), "pdf") = "pdf"


class ScopeNew(Form):
    origin: Text(300) = ""
    authorisation: Text(500) = ""
    description: Text(200) = ""
    allow_public: Text(5) = ""
    confirm: Text(5) = ""


class ScheduleAction(Form):
    action: Choice(("pause", "resume", "delete"), "") = ""


class Decide(Form):
    """approve / reject (proposals and targets) and the per-user admin actions."""
    action: Text(20) = ""
    confirm: Text(5) = ""


class TargetNew(Form):
    origin: Text(300) = ""
    authorised: Text(5) = ""
    description: Text(1000) = ""


class Upload(Form):
    model_config = ConfigDict(extra="ignore", frozen=True, arbitrary_types_allowed=True)
    report: Any = None


# ---- administration ---------------------------------------------------------------------------

class UserCreate(Form):
    username: Text(40) = ""
    role: Text(20) = "user"


class UserEdit(Form):
    username: Text(100) = ""
    role: OptText(20) = None


def scan_settings_model(keys) -> type[Form]:
    """A model with one optional field per editable scan limit (absent fields are left unchanged)."""
    from pydantic import create_model
    return create_model("ScanSettings", __base__=Form, **{k: (OptText(20), None) for k in keys})


# ---- readers ----------------------------------------------------------------------------------

def _read(model: type[Form], src) -> Form:
    data = {}
    for name, f in model.model_fields.items():
        key = f.alias or name
        if key in src:
            data[key] = src.getlist(key) if typing.get_origin(f.annotation) is list else src.get(key)
    try:
        return model.model_validate(data)
    except ValidationError:
        abort(400)


def form(model: type[Form]) -> Form:
    return _read(model, request.form)


def query(model: type[Form]) -> Form:
    return _read(model, request.args)


def files(model: type[Form]) -> Form:
    return _read(model, request.files)


class ThemeCookie(Form):
    triage_theme: Choice(("system", "light", "dark"), "system") = "system"


def theme_cookie() -> str:
    """The saved theme; anything unexpected in the cookie means "system"."""
    return _read(ThemeCookie, request.cookies).triage_theme
