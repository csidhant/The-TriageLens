import csv, sys, sqlite3, urllib.request, urllib.error
from triage import register
SHEET = "data/relabel.csv"
rows = list(csv.DictReader(open(SHEET, newline="", encoding="utf-8")))
fields = list(rows[0].keys()) if rows else ["finding_id", "label"]
found = {f.id: f for f in register.findings(register.connect())}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def save():
    with open(SHEET, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
def live(url):
    url = url.replace("http://juice-shop:3000", "http://127.0.0.1:3000")
    try:
        r = opener.open(urllib.request.Request(url, headers={"User-Agent": "relabel-check"}), timeout=15)
        status, headers, body = r.status, r.headers, r.read(1500)
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, e.headers, e.read(1500)
    except Exception as e:
        print("   Could not reach the lab:", e, "(is `make lab-up` running?)"); return
    print(f"\n--- LIVE RESPONSE NOW: GET {url}\nHTTP {status}")
    for k, v in headers.items(): print(f"{k}: {v}")
    print("\n" + body.decode("utf-8", "replace")[:1200])
todo = [r for r in rows if not (r.get("label") or "").strip()]
done = len(rows) - len(todo)
for r in todo:
    done += 1
    f = found.get(r["finding_id"])
    print("\n" + "=" * 90 + f"\nFINDING {done} of {len(rows)}: {r['name']}\n" + "=" * 90)
    print(f"{r['method']} {r['url']}   parameter: {r['parameter'] or '-'}")
    if f:
        print(f"source: {getattr(f.source, 'value', f.source)}   scanner risk: {f.scanner_risk}   confidence: {f.scanner_confidence}   CWE: {f.cwe}")
        print("\nWhat the scanner says:\n" + (f.description or "(no description)")[:700])
    if r["method"] == "GET" and f and f.source != "burp":
        live(r["url"])
    else:
        print("\n*** Check this one in Burp (it needs a POST, a login cookie, or it is a manual Burp finding). ***")
    while True:
        a = input("\nType  g = genuine   f = false_positive   e = show stored evidence   q = stop : ").strip().lower()
        if a == "q": save(); print("Saved. Run again to continue."); sys.exit(0)
        if a == "e" and f:
            for ev in f.evidence: print(f"\n[{ev.id}] {ev.kind}\n{ev.text[:800]}")
            continue
        if a in ("g", "f"):
            r["label"] = "genuine" if a == "g" else "false_positive"; save(); print("   Saved:", r["label"]); break
print("\nAll done. Next: triage label-kappa data/relabel.csv")
