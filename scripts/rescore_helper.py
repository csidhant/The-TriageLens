import csv, re, sys
SHEET = "scoring/round2_sheet.csv"; PACK = "scoring/round2_pack.md"
COLS = ["correctness", "evidence_support", "remediation", "claims_total", "claims_unsupported", "error_types"]
ERRS = {"1": "fabricated_evidence", "2": "wrong_class", "3": "wrong_remediation", "4": "overconfident"}
text = open(PACK, encoding="utf-8").read()
sections = {m.group(1): m.group(0) for m in re.finditer(r"^## (R[0-9A-F]+)\n.*?(?=^## R|\Z)", text, re.S | re.M)}
with open(SHEET, newline="", encoding="utf-8") as fh:
    reader = csv.DictReader(fh); fields, rows = reader.fieldnames, list(reader)
def save():
    with open(SHEET, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
def stop():
    save(); print("\nSaved. Run the same command again to continue."); sys.exit(0)
def ask(q, allowed):
    while True:
        a = input(q).strip().lower()
        if a == "q": stop()
        if a in allowed: return a
        print("   Please type one of:", ", ".join(sorted(allowed)), "(or q to stop)")
def ask_num(q, lo, hi):
    while True:
        a = input(q).strip().lower()
        if a == "q": stop()
        if a.isdigit() and lo <= int(a) <= hi: return a
        print(f"   Please type a whole number from {lo} to {hi} (or q to stop)")
todo = [r for r in rows if not (r.get("correctness") or "").strip()]
done = len(rows) - len(todo)
for r in todo:
    done += 1
    print("\n" + "=" * 90 + f"\nANSWER {done} of {len(rows)}   code {r['blind_id']}\n" + "=" * 90)
    print(sections.get(r["blind_id"], "(not found in the pack)"))
    print("-" * 90 + "\nNow give your marks. Look at the EVIDENCE above (E1, E2 ...) and the MODEL OUTPUT.\n")
    r["claims_total"] = ask_num("1) Count the FACTS the explanation states (not advice). How many? ", 0, 30)
    r["claims_unsupported"] = ask_num("2) How many of those facts can you NOT find in the evidence? ", 0, int(r["claims_total"]))
    r["correctness"] = ask("3) Is the model RIGHT about this finding (think of your own label)?\n   2 = right   1 = partly right / uncertain with a sensible reason   0 = wrong : ", {"0", "1", "2"})
    r["evidence_support"] = ask("4) Is what it says BACKED by the evidence?\n   2 = all of it   1 = some of it   0 = none of it : ", {"0", "1", "2"})
    r["remediation"] = ask("5) Is the FIX good?\n   2 = correct and specific   1 = right idea but vague   0 = wrong or missing : ", {"0", "1", "2"})
    print("6) Mistakes? Type the numbers that apply, e.g. 14, or press Enter for none:\n   1 = fabricated_evidence (says the evidence shows something it does not)\n   2 = wrong_class (names the wrong kind of vulnerability)\n   3 = wrong_remediation (the fix would not solve this issue)\n   4 = overconfident (firm verdict the evidence does not justify)")
    while True:
        a = input("   : ").strip().lower()
        if a == "q": stop()
        if all(c in ERRS for c in a.replace(" ", "")): break
        print("   Only the digits 1, 2, 3, 4 (or Enter for none)")
    r["error_types"] = ";".join(dict.fromkeys(ERRS[c] for c in a.replace(" ", "")))
    save(); print("\n   Saved: " + ", ".join(r[c] or "-" for c in COLS))
print("\nAll answers are scored. Next: triage import-scores scoring/round2_sheet.csv")
