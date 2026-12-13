"""Deterministic verifiers (plan Module 5): re-check a scan finding with one GET and plain code.

A verifier is the only automatic way a finding can become Confirmed. It sends one GET to the finding's URL
(lab targets only, through the same scan guard and pinned address as a scan) and tests the exact condition the
rule reports, for example "the Content-Security-Policy header is absent". Its result is one of:

  reproduced    the condition is present now                    -> final class Confirmed (by the verifier)
  absent        the condition is not present now                -> final class False Positive (by the verifier)
  inconclusive  the request failed or the rule cannot be tested -> no effect on the class

Only conditions that code can decide from one response are covered: missing security headers and version
banners. Everything else stays with the AI layer and a person. No model is involved anywhere in this file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from triage import scanguard
from triage.engines.base import Target
from triage.engines.builtin_engine import BANNERS, VERSION, Response, pinned_fetch

VERSION_TAG = "verify-1.0"


def _hv(r: Response, name: str) -> str:
    return (r.header(name) or "").strip()


def _csp_missing(r: Response) -> tuple[bool, str]:
    v = _hv(r, "Content-Security-Policy")
    return (not v, f"Content-Security-Policy: {v[:200]}" if v else "no Content-Security-Policy header")


def _xcto_missing(r: Response) -> tuple[bool, str]:
    v = _hv(r, "X-Content-Type-Options")
    return (v.lower() != "nosniff", f"X-Content-Type-Options: {v}" if v else "no X-Content-Type-Options header")


def _framing_missing(r: Response) -> tuple[bool, str]:
    xfo, csp = _hv(r, "X-Frame-Options"), _hv(r, "Content-Security-Policy")
    if xfo:
        return False, f"X-Frame-Options: {xfo}"
    if "frame-ancestors" in csp.lower():
        return False, "CSP has frame-ancestors"
    return True, "no X-Frame-Options header and no CSP frame-ancestors"


def _referrer_missing(r: Response) -> tuple[bool, str]:
    v = _hv(r, "Referrer-Policy")
    return (not v, f"Referrer-Policy: {v}" if v else "no Referrer-Policy header")


def _hsts_missing(r: Response) -> tuple[bool, str]:
    v = _hv(r, "Strict-Transport-Security")
    return (not v, f"Strict-Transport-Security: {v}" if v else "no Strict-Transport-Security header")


def _version_banner(r: Response) -> tuple[bool, str]:
    for name in BANNERS:
        v = _hv(r, name)
        if v and VERSION.search(v):
            return True, f"{name}: {v[:120]}"
    return False, "no version number in " + ", ".join(BANNERS) + " headers"


CHECKS: dict[str, tuple[str, Callable[[Response], tuple[bool, str]]]] = {
    "csp": ("Content-Security-Policy header absent", _csp_missing),
    "xcto": ("X-Content-Type-Options not nosniff", _xcto_missing),
    "framing": ("no anti-framing protection", _framing_missing),
    "referrer": ("Referrer-Policy header absent", _referrer_missing),
    "hsts": ("Strict-Transport-Security header absent (HTTPS only)", _hsts_missing),
    "version": ("version number in a server banner header", _version_banner),
}

# ZAP rule IDs whose condition is exactly one of the checks above.
ZAP_RULES = {"10038": "csp", "10021": "xcto", "10020": "framing", "10035": "hsts", "10036": "version"}
_BUILTIN_NAMES = [(re.compile(r"^Content-Security-Policy header"), "csp"),
                  (re.compile(r"^X-Content-Type-Options header"), "xcto"),
                  (re.compile(r"^No anti-framing protection"), "framing"),
                  (re.compile(r"^Referrer-Policy header"), "referrer"),
                  (re.compile(r"^Strict-Transport-Security header"), "hsts")]


def check_for(engine: str, rule_id: str, name: str) -> str | None:
    """Which check (if any) decides this finding. Imports are not re-checked: their target is not known to be ours."""
    if engine == "zap":
        return ZAP_RULES.get(str(rule_id))
    if engine == "builtin":
        if rule_id == "version_banners":
            return "version"
        if rule_id == "security_headers":
            for rx, key in _BUILTIN_NAMES:
                if rx.search(name):
                    return key
    return None


@dataclass
class Result:
    result: str     # reproduced | absent | inconclusive
    detail: str


def decide(check: str, resp: Response) -> Result:
    """Pure: the verdict of one check on one response."""
    label, fn = CHECKS[check]
    if check == "hsts" and not resp.url.startswith("https:"):
        return Result("inconclusive", "HSTS applies to HTTPS only")
    present, seen = fn(resp)
    return Result("reproduced" if present else "absent",
                  f"{VERSION_TAG} {check}: {label}? {'yes' if present else 'no'}. GET {resp.url} -> {resp.status}; {seen}")


def run(engine: str, rule_id: str, name: str, url: str, *, resolver=scanguard.resolve, fetch=pinned_fetch,
        scope: scanguard.Scope = scanguard.NO_SCOPE) -> Result:
    """One GET to a lab URL through the scan guard, then `decide`. Never raises for network trouble."""
    check = check_for(engine, rule_id, name)
    if check is None:
        return Result("inconclusive", "no deterministic verifier exists for this rule")
    try:
        origin, pinned = scanguard.check_target(url, resolver, scope)
        if not scanguard.in_scope(url, origin):
            return Result("inconclusive", "the URL is outside the target origin")
        public = scanguard.allows_public(origin, scope)
        target = Target(origin, pinned, lambda: scanguard.recheck(origin, pinned, resolver, public))
        target.recheck()
        resp = fetch(target, "GET", url)
    except scanguard.SafetyError as exc:
        return Result("inconclusive", f"refused by the scan guard: {exc}")
    except (OSError, ValueError) as exc:
        return Result("inconclusive", f"request failed: {type(exc).__name__}: {str(exc)[:160]}")
    return decide(check, resp)
