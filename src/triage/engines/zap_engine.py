"""ZAP adapter: drives the local ZAP daemon through its REST API (zapapi.ZapClient).

Phases, each run only if the plan asks for it: Spider, AJAX spider, Passive checks, Active scan.
Before each phase the target's DNS is checked again (rebinding). For specific and custom profiles only
the category's rules are switched on: a temporary scan policy for active rules and a passive-rule
selection that `close` restores. Rule IDs this ZAP does not have are logged and skipped.

Safety settings applied to every job: a fresh ZAP session, low thread counts, a context limited to the
target origin minus state-changing pages (SAFE_EXCLUDES), and a spider that does not submit POST forms.
"""

from __future__ import annotations

import time

from triage import scancats, scanguard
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


class ZapEngine(Engine):
    name = "zap"

    def __init__(self, zap, limits, clock=time.monotonic):
        self.zap, self.limits, self.clock = zap, limits, clock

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
        z.limit_load(self.limits.threads, self.limits.delay_ms)
        h.note(f"ZAP load: {self.limits.threads} threads per host, {self.limits.delay_ms} ms active-scan delay per request")
        z.spider_get_forms_only()
        ctx = f"scan-{int(self.clock() * 1000)}"
        h.state.update(ctx=ctx, ctx_id=z.new_context(ctx, target.origin, SAFE_EXCLUDES), policy=None, passive_changed=False)
        h.note(f"context limited to {target.origin}; excluded {len(SAFE_EXCLUDES)} state-changing URL patterns; POST forms not submitted")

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
        z, o = self.zap, h.target.origin
        if name == "Spider":
            h.state["sid"] = z.start_spider(o, h.state["ctx"])
        elif name == "AJAX spider":
            z.start_ajax(o, h.state["ctx"], max(1, self.limits.ajax_max_s // 60))
        elif name == "Active scan":
            pol = None if h.state["active"] == "default" else h.state["active"]
            h.state["sid"] = z.start_active(o, pol, h.state["ctx_id"])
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

    def progress(self, h: Handle) -> int:
        if h.done:
            return 100
        if h.state["i"] < 0:
            self._begin(h)
        pct, finished = self._phase_pct(h)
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
            return [u for u in self.zap.urls(h.target.origin) if scanguard.in_scope(u, h.target.origin)]
        except Exception:  # noqa: BLE001 - seeds are optional
            return []

    def results(self, h: Handle) -> list[ScanFinding]:
        z, origin = self.zap, h.target.origin
        raw: list[dict] = []
        while len(raw) < MAX_ALERTS:
            page = z.alerts(origin, len(raw), min(ALERT_PAGE, MAX_ALERTS - len(raw)))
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
        return out

    def close(self, h: Handle) -> None:
        if h.state.get("policy"):
            self.zap.remove_policy(h.state["policy"])
        if h.state.get("passive_changed"):
            self.zap.restore_passive()
