"""ZAP adapter: drives the local ZAP daemon through its REST API (zapapi.ZapClient).

Phases, each run only if the plan asks for it: Spider, AJAX spider, Passive checks, Active scan.
Before each phase the target's DNS is checked again (rebinding). For specific and custom profiles only
the category's rules are switched on: a temporary scan policy for active rules and a passive-rule
selection that `close` restores. Rule IDs this ZAP does not have are logged and skipped.

Safety settings applied to every job: a fresh ZAP session, low thread counts, a context limited to the
target origin minus state-changing pages (SAFE_EXCLUDES) and any paths the person excluded, and a spider that
does not submit POST forms.

Authenticated scans (scanauth): the context gets a login method and a user, the spider and active scan run
as that user, and forced-user mode covers the AJAX spider. `close` removes the user, the context and any
header rule again, so no credential stays inside ZAP after the job.
"""

from __future__ import annotations

import html
import re
import time
from urllib.parse import urljoin, urldefrag

from triage import scanauth, scancats, scanguard
from triage.engines.base import Engine, Handle, Target
from triage.scancats import Plan
from triage.scanfindings import ScanFinding, from_zap_alert

# Pages the crawlers and the active scan must not touch: they log the session out, reset the lab
# database or change its security level. Regexes match the full URL.
SAFE_EXCLUDES = (r"(?i).*/logout.*", r"(?i).*/signout.*", r"(?i).*/setup\.php.*", r"(?i).*/security\.php.*",
                 r"(?i).*/reset.*", r"(?i).*/delete.*")
MAX_ALERTS = 20000        # alerts read back from ZAP, in pages (active-scan alerts come last)
ALERT_PAGE = 500
MAX_PER_RULE = 25         # instances kept per rule (the rest are counted in the log)
MAX_MESSAGES = 150        # HTTP messages fetched for evidence

MAX_HOPS = 3              # script or meta redirects followed from the first page
# A page that only sends the browser elsewhere. ZAP's spider does not run scripts, so it stops there.
_JS_REDIRECT = re.compile(r"""\blocation(?:\.href)?\s{0,5}=\s{0,5}["']([^"'<>\s]{1,300})["']"""
                          r"""|\blocation\.(?:replace|assign)\(\s{0,5}["']([^"'<>\s]{1,300})["']""")
_META_REDIRECT = re.compile(r"""<meta\b[^>]{0,200}\bhttp-equiv\s?=\s?["']?refresh\b[^>]{0,200}?\burl\s?=\s?["']?([^"'>\s]{1,300})""", re.I)
_HAS_LINKS = re.compile(r"<(?:a|form|frame|iframe)\s", re.I)


def redirect_target(url: str, body: str) -> str | None:
    """Where a page without links of its own sends the browser by script or meta refresh, or None."""
    body = body[:20_000]
    if _HAS_LINKS.search(body):
        return None
    m = _META_REDIRECT.search(body) or _JS_REDIRECT.search(body)
    if not m:
        return None
    return urldefrag(urljoin(url, html.unescape(next(x for x in m.groups() if x))))[0]


def exclude_regex(origin: str, path: str) -> str:
    """A ZAP exclude regex for one path prefix on the target (for example /admin)."""
    return "^" + scanguard.origin_regex(origin) + re.escape("/" + path.strip().lstrip("/")) + ".*$"


class ZapEngine(Engine):
    name = "zap"

    def __init__(self, zap, limits, clock=time.monotonic, auth: "scanauth.Credential | None" = None,
                 excludes: tuple[str, ...] = ()):
        self.zap, self.limits, self.clock = zap, limits, clock
        self.auth, self.excludes = auth, tuple(excludes)

    # ---- set-up ---------------------------------------------------------------------------------

    def start(self, target: Target, plan: Plan) -> Handle:
        h = Handle(self.name, target, plan)
        try:
            return self._setup(h, target, plan)
        except Exception:
            self.close(h)      # the runner never sees this handle: undo rule changes here
            raise

    def _setup(self, h: Handle, target: Target, plan: Plan) -> Handle:
        z = self.zap
        h.note(f"ZAP {z.version()} reached")
        z.new_session()
        stale = scanauth.remove_stale(z)
        if stale:
            h.note(f"removed {stale} login setting(s) an interrupted earlier scan left inside ZAP")
        z.limit_load(self.limits.threads, self.limits.delay_ms)
        h.note(f"ZAP load: {self.limits.threads} threads per host, {self.limits.delay_ms} ms active-scan delay per request")
        z.spider_get_forms_only()
        ctx = f"scan-{int(self.clock() * 1000)}"
        h.state.update(ctx=ctx, ctx_id=z.new_context(ctx, target.origin, SAFE_EXCLUDES), policy=None, passive_changed=False)
        h.note(f"context limited to {target.origin}; excluded {len(SAFE_EXCLUDES)} state-changing URL patterns; POST forms not submitted")
        for path in self.excludes:
            z.exclude_from_context(ctx, exclude_regex(target.origin, path))
        if self.excludes:
            h.note(f"also excluded the paths you listed: {', '.join(self.excludes)}")
        h.state["auth"] = None
        if self.auth is not None:
            try:
                h.state["auth"] = scanauth.configure_zap(z, self.auth, target.origin, ctx, h.state["ctx_id"])
            except scanauth.CredentialError:
                try:                    # take away whatever part of the login ZAP did accept
                    z.disable_forced_user()
                    z.remove_context(ctx)
                except Exception:  # noqa: BLE001 - the next job's new session clears it anyway
                    pass
                raise
            h.note(f"login set up: {self.auth.describe()}; spider and active scan run as the logged-in user")

        passive_use: list[int] = []
        if plan.passive_rules is not None:
            use, missing = scancats.split_known(plan.passive_rules, z.passive_rule_ids())
            passive_use = use
            if missing:
                h.note(f"this ZAP has no passive rule IDs {missing}; skipped")
            z.only_passive(use)
            h.state["passive_changed"] = True
            h.note(f"passive rules limited to {use}" if use else "all passive rules switched off for this scan")
        active = None
        if plan.active_rules is None:
            active = "default"
            h.note("active scan: ZAP default policy (all active rules)")
        elif plan.active_rules:
            use, missing = scancats.split_known(plan.active_rules, z.active_rule_ids())
            if missing:
                h.note(f"this ZAP has no active rule IDs {missing}; skipped")
            if use:
                policy = f"triage-{ctx}"
                z.make_policy(policy, use)
                h.state["policy"] = policy
                active = policy
                h.note(f"active rules limited to {use}")
            else:
                h.note("none of the requested active rules exist in this ZAP; no active scan")
        has_passive = plan.passive_rules is None or bool(passive_use)
        if plan.kind in ("specific", "custom") and active is None and not has_passive and not plan.builtin:
            raise RuntimeError("none of this profile's rules exist in this ZAP version and it has no built-in checks")

        phases = ["Spider"]
        if plan.ajax_spider:
            phases.append("AJAX spider")
        phases.append("Passive checks")
        if active:
            phases.append("Active scan")
        h.state.update(phases=phases, i=-1, sid=None, began=0.0, active=active, passive_polls=0)
        return h

    # ---- polling --------------------------------------------------------------------------------

    def _begin(self, h: Handle) -> None:
        h.state["i"] += 1
        if h.state["i"] >= len(h.state["phases"]):
            h.done, h.phase = True, ""
            return
        h.target.recheck()
        name = h.state["phases"][h.state["i"]]
        h.phase = name
        h.state["began"] = self.clock()
        z, o = self.zap, scanguard.plain_origin(h.target.origin)
        uid = (h.state.get("auth") or {}).get("user_id")
        if name == "Spider":
            h.state["sid"] = (z.start_spider_as_user(o, h.state["ctx_id"], uid) if uid is not None
                              else z.start_spider(o, h.state["ctx"]))
        elif name == "AJAX spider":
            z.start_ajax(o, h.state["ctx"], max(1, self.limits.ajax_max_s // 60))
        elif name == "Active scan":
            pol = None if h.state["active"] == "default" else h.state["active"]
            h.state["sid"] = (z.start_active_as_user(o, h.state["ctx_id"], uid, pol) if uid is not None
                              else z.start_active(o, pol, h.state["ctx_id"]))
        h.note(f"{name} started")

    def _phase_pct(self, h: Handle) -> tuple[int, bool]:
        """(percent of the current phase, finished?)"""
        z, name = self.zap, h.phase
        elapsed = self.clock() - h.state["began"]
        if name == "Spider":
            pct = z.spider_status(h.state["sid"])
            if pct < 100 and elapsed > self.limits.spider_max_s:
                z.stop_spider(h.state["sid"])
                h.note("Spider hit its time limit and was stopped")
                return 100, True
            return pct, pct >= 100
        if name == "AJAX spider":
            if not z.ajax_running():
                return 100, True
            if elapsed > self.limits.ajax_max_s + 30:
                z.stop_ajax()
                h.note("AJAX spider hit its time limit and was stopped")
                return 100, True
            return min(99, int(100 * elapsed / max(1, self.limits.ajax_max_s))), False
        if name == "Passive checks":
            h.state["passive_polls"] += 1
            left = z.passive_remaining()
            if left == 0 or h.state["passive_polls"] > 60:
                return 100, True
            return 50, False
        if name == "Active scan":
            pct = z.active_status(h.state["sid"])
            if pct < 100 and elapsed > self.limits.active_max_s:
                z.stop_active(h.state["sid"])
                h.note("Active scan hit its time limit and was stopped")
                return 100, True
            return pct, pct >= 100
        return 100, True

    def _follow_redirect(self, h: Handle) -> bool:
        """After the spider: if the page it started from only redirects by script, crawl on from there.

        Same rules as the first crawl: the address must be on the target, not excluded, and not seen before."""
        st, origin = h.state, h.target.origin
        seen = st.setdefault("starts", [scanguard.plain_origin(origin)])
        if len(seen) > MAX_HOPS:
            return False
        page = next((r for r in self.stored_responses(h) if r.body.strip()                  # ZAP also lists the address without its slash, empty
                     and r.url.rstrip("/") == seen[-1].rstrip("/")), None)
        nxt = redirect_target(page.url, page.body) if page else None
        if not nxt or nxt in seen or not scanguard.in_scope(nxt, origin):
            return False
        if any(re.match(x, nxt) for x in (*SAFE_EXCLUDES, *(exclude_regex(origin, p) for p in self.excludes))):
            h.note("the first page redirects by script to an excluded path; not followed")
            return False
        h.target.recheck()
        seen.append(nxt)
        uid = (st.get("auth") or {}).get("user_id")
        st["sid"] = (self.zap.start_spider_as_user(nxt, st["ctx_id"], uid, subtree=False) if uid is not None
                     else self.zap.start_spider(nxt, st["ctx"], subtree=False))
        st["began"] = self.clock()
        h.note(f"the page only redirects by script; crawling on from {nxt[:200]}")
        return True

    def progress(self, h: Handle) -> int:
        if h.done:
            return 100
        if h.state["i"] < 0:
            self._begin(h)
        pct, finished = self._phase_pct(h)
        if finished and h.phase == "Spider" and self._follow_redirect(h):
            pct, finished = 50, False
        if finished:
            h.note(f"{h.phase} finished")
            self._begin(h)
            pct = 0
        n = len(h.state["phases"])
        return 100 if h.done else min(99, (100 * h.state["i"] + pct) // n)

    def stop(self, h: Handle) -> None:
        z = self.zap
        if h.phase == "Spider" and h.state.get("sid") is not None:
            z.stop_spider(h.state["sid"])
        elif h.phase == "AJAX spider":
            z.stop_ajax()
        elif h.phase == "Active scan" and h.state.get("sid") is not None:
            z.stop_active(h.state["sid"])
        if h.phase:
            h.note(f"{h.phase} stopped on request")
        h.stopped = h.done = True

    # ---- results --------------------------------------------------------------------------------

    def discovered_urls(self, h: Handle) -> list[str]:
        try:
            return [u for u in self.zap.urls(scanguard.zap_base(h.target.origin)) if scanguard.in_scope(u, h.target.origin)]
        except Exception:  # noqa: BLE001 - seeds are optional
            return []

    def stored_responses(self, h: Handle, limit: int = 20) -> list:
        """Responses ZAP already received from the target (for technology detection; sends nothing)."""
        from types import SimpleNamespace
        out = []
        try:
            msgs = self.zap.messages(scanguard.zap_base(h.target.origin), 0, limit)
        except Exception:  # noqa: BLE001 - a hint only
            return []
        for m in msgs:
            url = str(m.get("requestHeader", "")).split(" ", 2)[1] if " " in str(m.get("requestHeader", "")) else ""
            if not scanguard.in_scope(url, h.target.origin):
                continue
            lines = str(m.get("responseHeader", "")).splitlines()[1:]
            headers = [tuple(x.strip() for x in ln.split(":", 1)) for ln in lines if ":" in ln]
            out.append(SimpleNamespace(url=url, headers=headers, body=str(m.get("responseBody", ""))[:200_000]))
        return out

    def results(self, h: Handle) -> list[ScanFinding]:
        z, origin = self.zap, h.target.origin
        raw: list[dict] = []
        while len(raw) < MAX_ALERTS:
            page = z.alerts(scanguard.zap_base(origin), len(raw), min(ALERT_PAGE, MAX_ALERTS - len(raw)))
            raw.extend(page)
            if len(page) < ALERT_PAGE:
                break
        if len(raw) >= MAX_ALERTS:
            h.note(f"read the first {MAX_ALERTS} alerts only; later alerts were not read")
        alerts = [a for a in raw if scanguard.in_scope(str(a.get("url", "")), origin)]
        per_rule: dict[str, int] = {}
        out, dropped, fetched = [], 0, 0
        for a in alerts:
            rid = str(a.get("pluginId", ""))
            per_rule[rid] = per_rule.get(rid, 0) + 1
            if per_rule[rid] > MAX_PER_RULE:
                dropped += 1
                continue
            msg = None
            if a.get("messageId") and fetched < MAX_MESSAGES:
                try:
                    msg = z.message(str(a["messageId"]))
                    fetched += 1
                except Exception:  # noqa: BLE001 - evidence is best effort
                    msg = None
            out.append(from_zap_alert(a, msg))
        if dropped:
            h.note(f"kept {MAX_PER_RULE} instances per rule; {dropped} further instances counted but not stored")
        if h.state.get("auth") is not None and h.state["auth"].get("rule"):
            h.note("login by session header: ZAP added it to every request to the target (it keeps no login statistics "
                   "for this method; if the session expired during the scan, later pages were scanned signed out)")
        elif h.state.get("auth") is not None:
            st = z.auth_stats(scanguard.plain_origin(origin))
            if st:
                h.note("login statistics from ZAP: " + ", ".join(f"{k.removeprefix('stats.auth.')} {v}" for k, v in sorted(st.items())))
            else:
                h.note("ZAP reported no login statistics for this site; check the findings for pages behind the login")
        return out

    def close(self, h: Handle) -> None:
        if h.state.get("auth") is not None:
            scanauth.unconfigure_zap(self.zap, h.state["auth"], h.state["ctx"])
        if h.state.get("policy"):
            self.zap.remove_policy(h.state["policy"])
        if h.state.get("passive_changed"):
            self.zap.restore_passive()
