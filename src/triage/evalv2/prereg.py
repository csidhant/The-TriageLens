"""Pre-registered detection runs. The runner and the dashboard's run button accept only a spec listed here,
and a spec refuses to run unless the frozen ground truth's sha256 equals the one written below.

Changing a spec after its first run would break the pre-registration: add a new spec with a new id instead.
The matching rules and the "framework with AI" filter rule are in match.py; their text is part of the spec's
hash (rules_sha256), which every run stores.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import asdict, dataclass, field

from triage import analysis
from triage.evalv2 import match


@dataclass(frozen=True)
class Spec:
    id: str
    title: str
    gt_set: str
    gt_csv: str
    gt_sha256: str
    target: str
    origin: str
    categories: tuple[str, ...]
    zap: dict = field(default_factory=dict)
    builtin: dict = field(default_factory=dict)
    ai: dict = field(default_factory=dict)
    not_run: dict = field(default_factory=dict)

    def rules_sha256(self) -> str:
        return hashlib.sha256(inspect.getsource(match).encode("utf-8")).hexdigest()

    def config(self) -> dict:
        d = asdict(self)
        d["rules_sha256"] = self.rules_sha256()
        return d


BENCHMARK_S200 = Spec(
    id="benchmark-1.2-s200-v1",
    title="OWASP Benchmark 1.2, 200-case stratified subset",
    gt_set="owasp-benchmark-1.2-s200",
    gt_csv="data/groundtruth/owasp-benchmark-1.2/benchmark-1.2-s200.csv",
    gt_sha256="fc7540a04c14e0976062aa627172cf4f06a0440d05ee9091024c546327b5de53",
    target="OWASP Benchmark 1.2 (Java), lab container behind 127.0.0.1:8443",
    origin="https://127.0.0.1:8443/",
    categories=("sqli", "xss", "cmdi", "pathtraver", "securecookie"),
    zap={
        "seeding": "one request per item, built as the Benchmark crawler builds it (GET with the query if the case "
                   "has query inputs, otherwise a form POST; its headers and cookies), sent through ZAP; no spider",
        "policy": "ZAP default policy, default strength and threshold (all active rules)",
        "injectable_add": 12,           # cookies (4) + headers (8), added to ZAP's own default targets
        "headers_all_requests": True,
        "threads_per_host": 4,
        "delay_ms": 0,
        "max_active_s": 6 * 3600,
        "confidences": "all, including Low",
    },
    builtin={"checks": "all built-in checks (quick plan)", "pages": "the item URLs (GET only, as the built-in engine "
             "never sends anything else)", "max_requests": 400},
    ai={"model": "qwen3.5-9b", "prompt_version": analysis.PROMPT_VERSION, "k": 3, "seed": 1000, "temperature": 0.2,
        "num_ctx": 8192, "knowledge_excluded": "dvwa+juice-shop (DEFAULT_EXCLUDE_TAGS)",
        "unit": "one representative finding per (category, endpoint, parameter), see match.py",
        "filter": "framework_ai drops findings classed False Positive; every other class stays reported"},
    not_run={"burp": "Burp Suite Community has no scanner and no Burp Pro licence or export is available. The plan says "
                     "to drop this row rather than use manual Burp items, so it is not run."},
)

SPECS = {s.id: s for s in (BENCHMARK_S200,)}


def get(spec_id: str) -> Spec:
    if spec_id not in SPECS:
        raise KeyError(f"{spec_id} is not a pre-registered run; known: {', '.join(SPECS)}")
    return SPECS[spec_id]


def describe(spec: Spec) -> str:
    return json.dumps(spec.config(), indent=1, sort_keys=True)
