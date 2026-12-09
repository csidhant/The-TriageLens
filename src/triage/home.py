"""The Home page (plan Module 8 and its wireframe): status first, then counts, then what needs a person.

Everything here is read from stored data and counted by code; nothing is decided here. A finding's class is
levels.decide's final class (Confirmed only from a verifier or a person). Admins see system-wide numbers,
a user sees only their own scans and uploads.

Definitions used on the page
  open finding          final class is not Confirmed and not False Positive
  needs a decision      open and classed Likely, Potential or Needs Manual Verification, by the AI or by the
                        category rule (assisted-manual categories always need a person); queue order is severity,
                        then Needs Manual Verification, Potential, Likely, so the least certain rise to the top
  not analysed          open, no AI analysis and no category rule
  confirmed by you      the latest manual verification is "genuine" and was made by the signed-in user
"""

from __future__ import annotations

from collections import Counter

from triage import findingtriage, normalise, scanfindings, scans

SEV_ORDER = normalise.SEVERITIES                                   # Critical .. Info
LEVEL_ORDER = ("Confirmed", "Likely", "Potential", "False Positive", "Needs Manual Verification", "Not analysed")
QUEUE_LEVEL = {"Needs Manual Verification": 0, "Potential": 1, "Likely": 2}
QUEUE_MAX = 15
RUNNING = ("queued", "running", "stopping")


def _sev_key(s: str) -> int:
    return SEV_ORDER.index(s) if s in SEV_ORDER else len(SEV_ORDER)


def summary(scan_conn, upload_rows, owner: str | None, user: str) -> dict:
    jobs = scans.history(scan_conn, 100000, owner)
    states = Counter(j["state"] for j in jobs)
    items = []
    for j in jobs:
        rows = scanfindings.for_job(scan_conn, j["id"])
        for d in findingtriage.layered(scan_conn, rows):
            d["job"] = j
            d["severity"] = normalise.severity(d["severity"]) or d["severity"]   # older scans stored "Informational"
            items.append(d)
    finals = Counter(d["decision"].final for d in items)
    open_items = [d for d in items if d["decision"].final not in ("Confirmed", "False Positive")]
    needs = [d for d in open_items if d["decision"].final in QUEUE_LEVEL]
    needs.sort(key=lambda d: (_sev_key(d["severity"]), QUEUE_LEVEL[d["decision"].final], d["id"]))
    confirmed_by_you = 0
    for d in items:
        manual = [v for v in d["verifications"] if v["kind"] == "manual"]
        if manual and manual[-1]["result"] == "genuine" and manual[-1]["by_user"] == user:
            confirmed_by_you += 1
    sev_all = Counter(d["severity"] for d in items)
    return {
        "scans": {"total": len(jobs), "completed": states.get("done", 0), "running": sum(states.get(s, 0) for s in RUNNING),
                  "failed": states.get("failed", 0), "stopped": states.get("stopped", 0)},
        "findings": len(items),
        "severity_all": {s: sev_all.get(s, 0) for s in SEV_ORDER},
        "open": len(open_items),
        "open_by_severity": {s: sum(1 for d in open_items if d["severity"] == s) for s in SEV_ORDER},
        "open_by_category": Counter(d["category"] for d in open_items).most_common(8),
        "levels": {k: finals.get(k, 0) for k in LEVEL_ORDER},
        "needs_decision": len(needs),
        "not_analysed": sum(1 for d in open_items if d["decision"].final == "Not analysed"),
        "confirmed_by_you": confirmed_by_you,
        "queue": needs[:QUEUE_MAX],
        "recent_scans": jobs[:6],
        "uploads": {"count": len(upload_rows), "findings": sum(u["n_findings"] or 0 for u in upload_rows)},
    }
