"""Minimal client for the OWASP ZAP REST API, local only.

ZAP must be running on this machine (for example `zap.sh -daemon -port 8090 -config api.key=KEY`).
The client refuses any ZAP address that is not loopback, because ZAP's own traffic and its
results must not travel over a network.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

from triage.safety import SafetyError, _host_port, _is_loopback


AJAX_BROWSERS = 1        # headless browsers the AJAX spider may open at once


class ZapError(RuntimeError):
    pass


class ZapClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8090", api_key: str = "", timeout_s: float = 30):
        host, _ = _host_port(base_url)
        if not _is_loopback(host):
            raise SafetyError(f"refusing ZAP at {host}: the scanner API must be on this machine")
        self.base = base_url.rstrip("/")
        self.key = api_key
        self.timeout = timeout_s

    def _raw(self, path: str, **params) -> bytes:
        q = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in params.items() if v is not None}
        url = f"{self.base}{path}?{urllib.parse.urlencode(q)}"
        # The key goes in ZAP's header, not the URL, so it never appears in a URL, an error message or a log.
        req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.key} if self.key else {})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read()
        except OSError as exc:
            raise ZapError(f"ZAP API call {path} failed: {exc}") from None

    def _json(self, path: str, **params) -> dict:
        try:
            return json.loads(self._raw(path, **params))
        except json.JSONDecodeError:
            raise ZapError(f"ZAP API call {path} returned something that is not JSON") from None

    def _poll(self, path: str, attempts: int = 3, **params) -> dict:
        """A read-only status view, asked up to `attempts` times: a ZAP that is busy (for example while the AJAX
        spider drives a browser) can miss one reply, and that alone must not fail the whole scan."""
        for i in range(attempts):
            try:
                return self._json(path, **params)
            except ZapError:
                if i == attempts - 1:
                    raise
        return {}

    def version(self) -> str:
        return self._json("/JSON/core/view/version/").get("version", "")

    def new_session(self) -> None:
        """Start an empty ZAP session: no sites, alerts or contexts from earlier scans carry over."""
        self._json("/JSON/core/action/newSession/", overwrite="true")

    def new_context(self, name: str, origin: str, excludes: tuple[str, ...] = ()) -> str:
        """A context covering only `origin`, minus the `excludes` regexes. Returns the context id."""
        import re
        cid = str(self._json("/JSON/context/action/newContext/", contextName=name).get("contextId", ""))
        self._json("/JSON/context/action/includeInContext/", contextName=name, regex="^" + re.escape(origin.rstrip("/")) + "/.*$")
        for rx in excludes:
            self._json("/JSON/context/action/excludeFromContext/", contextName=name, regex=rx)
        return cid

    def spider_get_forms_only(self) -> None:
        """The spider may fill in GET forms but must not submit POST forms (they change lab state)."""
        self._json("/JSON/spider/action/setOptionPostForm/", Boolean=False)

    def start_ajax(self, url: str, context: str, max_minutes: int) -> None:
        self._json("/JSON/ajaxSpider/action/setOptionMaxDuration/", Integer=max_minutes)
        self._json("/JSON/ajaxSpider/action/setOptionBrowserId/", String="firefox-headless")
        # ZAP's default is one browser per CPU core (8 on an 8-core VM, several GB of RAM): that froze the lab VM.
        self._json("/JSON/ajaxSpider/action/setOptionNumberOfBrowsers/", Integer=AJAX_BROWSERS)
        self._json("/JSON/ajaxSpider/action/scan/", url=url, inScope=True, contextName=context, subtreeOnly=True)

    def ajax_running(self) -> bool:
        return self._poll("/JSON/ajaxSpider/view/status/").get("status") == "running"

    def stop_ajax(self) -> None:
        self._json("/JSON/ajaxSpider/action/stop/")

    def urls(self, baseurl: str) -> list[str]:
        return list(self._json("/JSON/core/view/urls/", baseurl=baseurl).get("urls", []))

    def alerts(self, baseurl: str, start: int = 0, count: int = 500) -> list[dict]:
        return list(self._json("/JSON/alert/view/alerts/", baseurl=baseurl, start=start, count=count).get("alerts", []))

    def message(self, message_id: str) -> dict:
        return dict(self._json("/JSON/core/view/message/", id=message_id).get("message", {}))

    def limit_load(self, threads: int = 2, delay_ms: int = 0) -> None:
        self._json("/JSON/ascan/action/setOptionThreadPerHost/", Integer=threads)
        self._json("/JSON/spider/action/setOptionThreadCount/", Integer=threads)
        self._json("/JSON/ascan/action/setOptionDelayInMs/", Integer=delay_ms)

    def start_spider(self, url: str, context: str) -> str:
        return str(self._json("/JSON/spider/action/scan/", url=url, contextName=context, subtreeOnly=True, recurse=True)["scan"])

    def spider_status(self, sid: str) -> int:
        return int(self._poll("/JSON/spider/view/status/", scanId=sid)["status"])

    def stop_spider(self, sid: str) -> None:
        self._json("/JSON/spider/action/stop/", scanId=sid)

    def start_active(self, url: str, policy: str | None = None, context_id: str | None = None) -> str:
        return str(self._json("/JSON/ascan/action/scan/", url=url, recurse=True, inScopeOnly=True,
                              scanPolicyName=policy, contextId=context_id or None)["scan"])

    def active_rule_ids(self) -> set[int]:
        return {int(s["id"]) for s in self._json("/JSON/ascan/view/scanners/").get("scanners", [])}

    def passive_rule_ids(self) -> set[int]:
        return {int(s["id"]) for s in self._json("/JSON/pscan/view/scanners/").get("scanners", [])}

    def make_policy(self, name: str, rule_ids: list[int]) -> None:
        """A scan policy with only these active rules switched on."""
        self._json("/JSON/ascan/action/addScanPolicy/", scanPolicyName=name)
        self._json("/JSON/ascan/action/disableAllScanners/", scanPolicyName=name)
        if rule_ids:
            self._json("/JSON/ascan/action/enableScanners/", ids=",".join(map(str, rule_ids)), scanPolicyName=name)

    def remove_policy(self, name: str) -> None:
        self._json("/JSON/ascan/action/removeScanPolicy/", scanPolicyName=name)

    def only_passive(self, rule_ids: list[int]) -> None:
        self._json("/JSON/pscan/action/disableAllScanners/")
        if rule_ids:
            self._json("/JSON/pscan/action/enableScanners/", ids=",".join(map(str, rule_ids)))

    def restore_passive(self) -> None:
        self._json("/JSON/pscan/action/enableAllScanners/")

    def active_status(self, sid: str) -> int:
        return int(self._poll("/JSON/ascan/view/status/", scanId=sid)["status"])

    def stop_active(self, sid: str) -> None:
        self._json("/JSON/ascan/action/stop/", scanId=sid)

    def passive_remaining(self) -> int:
        return int(self._poll("/JSON/pscan/view/recordsToScan/")["recordsToScan"])

    # ---- used by the detection evaluation (evalv2.detect) ----------------------------------------

    def send_request(self, raw: str) -> None:
        """Send one raw HTTP request through ZAP, so it enters the history and the passive scanner sees it."""
        self._json("/JSON/core/action/sendRequest/", request=raw, followRedirects=False)

    def injection_options(self) -> tuple[int, bool]:
        """(TargetParamsInjectable bitmask, ScanHeadersAllRequests)."""
        inj = int(self._json("/JSON/ascan/view/optionTargetParamsInjectable/")["TargetParamsInjectable"])
        hdr = str(self._json("/JSON/ascan/view/optionScanHeadersAllRequests/")["ScanHeadersAllRequests"]).lower() == "true"
        return inj, hdr

    def set_injection_options(self, injectable: int, headers_all_requests: bool) -> None:
        self._json("/JSON/ascan/action/setOptionTargetParamsInjectable/", Integer=injectable)
        self._json("/JSON/ascan/action/setOptionScanHeadersAllRequests/", Boolean=headers_all_requests)

    def report(self) -> dict:
        """The traditional JSON report the importer already understands."""
        return json.loads(self._raw("/OTHER/core/other/jsonreport/"))
