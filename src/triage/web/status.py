"""Status chips for the top bar (plan "How it should look"): model, ZAP, study.

Each probe is one short request (1 s timeout) to a local address that is already checked elsewhere
(llm.assert_local_llm, zapapi's loopback rule). Results are cached for 30 s, so a page view rarely waits.
In testing mode nothing is probed unless a test sets STATUS_PROBE.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request

TTL_S = 30
TIMEOUT_S = 1.0
_cache: dict = {}
_lock = threading.Lock()


def _model() -> bool:
    from triage import llm
    c = llm.make_client()
    path = "/api/tags" if isinstance(c, llm.OllamaClient) else "/v1/models"
    with urllib.request.urlopen(c.base_url + path, timeout=TIMEOUT_S) as r:
        json.loads(r.read())
    return True


def _zap(url: str) -> bool:
    from triage import secretstore, zapapi
    return bool(zapapi.ZapClient(url, secretstore.get("TRIAGE_ZAP_KEY"), timeout_s=TIMEOUT_S).version())


def probe(zap_url: str) -> dict:
    out = {}
    for name, fn in (("model", _model), ("zap", lambda: _zap(zap_url))):
        try:
            out[name] = "up" if fn() else "down"
        except Exception:  # noqa: BLE001 - any failure means "not reachable now"
            out[name] = "down"
    return out


def current(zap_url: str, probe_fn=None, now=time.monotonic) -> dict:
    """{'model': 'up'|'down', 'zap': 'up'|'down'}, at most TTL_S old."""
    fn = probe_fn or (lambda: probe(zap_url))
    with _lock:
        hit = _cache.get("v")
        if hit and now() - hit[0] < TTL_S and hit[2] is fn.__class__:
            return hit[1]
    val = fn()
    with _lock:
        _cache["v"] = (now(), val, fn.__class__)
    return val


def clear() -> None:
    with _lock:
        _cache.clear()
