"""Week 1 go/no-go pilot (proposal 7.3 "Model", risk register row 1).

Runs N findings from a ZAP report through each candidate model once and
reports seconds per finding and valid-JSON rate. It uses the condition C
prompt (the longer of the two), so the timing is a fair upper bound. Pilot
outputs are not results and are not stored in the register.

    python scripts/pilot_models.py lab/reports/zap-baseline-plus.json \
        --models qwen2.5:7b-instruct llama3.1:8b --n 10

Writes data/pilot/pilot_<timestamp>.csv. Decision rule (write it in the log
before you look): pick the model with valid JSON >= 90% and the lower median
latency; if neither reaches 90%, try a smaller model.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from triage import prompts
from triage.evaluate import parse_output
from triage.llm import make_client
from triage.parsers.zap import load_report
from triage.schema import Finding


def pick(findings: list[Finding], n: int) -> list[Finding]:
    """One finding per distinct alert name first, so the pilot sees variety."""
    seen, chosen = set(), []
    for f in findings:
        if f.name not in seen:
            seen.add(f.name)
            chosen.append(f)
    rest = [f for f in findings if f not in chosen]
    return (chosen + rest)[:n]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--out-dir", default="data/pilot")
    args = ap.parse_args()

    findings = pick(load_report(args.report), args.n)
    client = make_client()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"pilot_{datetime.now():%Y%m%d_%H%M%S}.csv"

    rows = []
    for model in args.models:
        digest = client.model_digest(model)
        for f in findings:
            system, user = prompts.build("C", f)
            res = client.chat(model, system, user, temperature=0.2, seed=1)
            try:
                parse_output(res.content)
                valid = True
            except (json.JSONDecodeError, ValidationError):
                valid = False
            rows.append({"model": model, "digest": digest, "finding_id": f.id, "alert": f.name,
                         "latency_s": round(res.latency_s, 2), "valid_json": valid,
                         "prompt_tokens": res.prompt_tokens, "output_tokens": res.output_tokens})
            print(f"{model:28} {res.latency_s:6.1f}s valid={valid}  {f.name[:50]}")

    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print("\nmodel                         median s   valid JSON")
    for model in args.models:
        mine = [r for r in rows if r["model"] == model]
        med = statistics.median(r["latency_s"] for r in mine)
        ok = sum(r["valid_json"] for r in mine) / len(mine)
        print(f"{model:28} {med:9.1f}   {ok:6.0%}")
    print(f"\nwrote {out_path}")


if __name__ == "__main__":
    main()
