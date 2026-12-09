"""End-to-end run of the whole pipeline with a fake model (no Ollama needed)."""

import csv
import json
import re
from pathlib import Path

import pytest

from triage import evaluate, register
from triage.cli import main
from triage.llm import LLMResult

FIX = Path(__file__).parent / "fixtures"


class FakeClient:
    """Condition C: cites E1 and quotes its first line. Condition B: no citations.
    The first call of all returns broken JSON, to exercise the retry."""

    def __init__(self):
        self.calls = 0

    def model_digest(self, model):
        return "sha256:fake"

    def chat(self, model, system, user, *, temperature, seed, num_ctx, json_mode):
        self.calls += 1
        if self.calls == 1:
            return LLMResult(model, "not json", 0.1, 10, 2)
        m = re.search(r"\[E1\] [a-z_]+:\n(.+)", user)
        verdict = "false_positive" if "Content Security Policy" in user and seed % 2 else "genuine"
        body = {"verdict": verdict, "explanation": "because", "validation_step": "repeat it",
                "remediation": "fix it", "confidence": 0.7, "cited_evidence": [], "quotations": []}
        if m:
            body["cited_evidence"] = ["E1", "E9"] if "SQL" in user else ["E1"]
            body["quotations"] = [{"evidence_id": "E1", "text": m.group(1)[:20]}]
        return LLMResult(model, json.dumps(body), 0.5, 100, 50)


def fill_csv(path, fn):
    rows = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
    for r in rows:
        fn(r)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


def test_full_pipeline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db = str(tmp_path / "reg.db")
    run = lambda *a: main(["--db", db, *a])

    assert run("import-zap", str(FIX / "zap_sample_plus.json")) == 0
    assert run("import-burp", str(FIX / "burp_saved_items.xml")) == 0
    assert run("build-set") == 0
    conn = register.connect(db)
    ws = register.findings(conn)
    assert len(ws) == 5  # 4 ZAP + 2 Burp, Burp SQLi merged into ZAP SQLi

    # Evaluation must refuse before labels are frozen.
    with pytest.raises(RuntimeError):
        evaluate.run(conn, FakeClient(), "fake")

    assert run("label-sheet", "--out", "labels.csv") == 0
    labels = ["genuine", "false_positive", "genuine", "false_positive", "unverifiable"]
    it = iter(labels)
    fill_csv("labels.csv", lambda r: r.update(label=next(it), wstg_test="WSTG-INPV-05", labelled_at="2026-11-01"))
    assert run("freeze", "labels.csv", "--log", "log.md", "--minimum", "3") == 0
    assert "sha256=" in Path("log.md").read_text()
    assert run("freeze", "labels.csv", "--log", "log.md", "--minimum", "3") == 1  # no silent refreeze
    assert run("build-set") == 1  # working set locked once labels exist

    assert run("relabel-sheet", "--out", "relabel.csv", "--fraction", "0.6") == 0
    fill_csv("relabel.csv", lambda r: r.update(label="genuine"))
    assert run("label-kappa", "relabel.csv") == 0

    client = FakeClient()
    assert evaluate.run(conn, client, "fake", pilot=True, pilot_n=2, repeats=1, progress=lambda s: None) == 4
    n = evaluate.run(conn, client, "fake", repeats=3, progress=lambda s: None)
    assert n == 5 * 2 * 3
    assert evaluate.run(conn, client, "fake", repeats=3, progress=lambda s: None) == 0  # resumable
    rows = register.outputs(conn, "fake")
    assert len(rows) == 30 and all(r["valid"] for r in rows)
    assert len(register.outputs(conn, "fake", pilot=True)) == 4
    run_row = conn.execute("SELECT * FROM runs WHERE is_pilot = 0 LIMIT 1").fetchone()
    for col in ("model_digest", "prompt_version", "temperature", "seed", "labels_sha256"):
        assert run_row[col] is not None  # FR7 log completeness
    sqli_c = [r for r in rows if r["condition"] == "C" and "40018" in r["finding_id"]]
    assert all(json.loads(r["checker_json"])["unknown_ids"] == ["E9"] for r in sqli_c)

    # Blind scoring, round 1 and the re-score.
    assert run("export-blind", "--model", "fake", "--n", "4") == 0
    sheet = Path("scoring/round1_sheet.csv")
    text = sheet.read_text()
    header = text.split("\n")[0].lower()
    assert "condition" not in header and header.count("remediation") == 2
    fill_csv(sheet, lambda r: r.update(correctness="2", evidence_support="1", remediation="2",
                                       claims_total="3", claims_unsupported="1", error_types="overconfident"))
    assert run("import-scores", str(sheet)) == 0
    assert run("export-rescore") == 0
    fill_csv("scoring/round2_sheet.csv", lambda r: r.update(correctness="2", evidence_support="1", remediation="2",
                                                            claims_total="3", claims_unsupported="0", error_types=""))
    assert run("import-scores", "scoring/round2_sheet.csv") == 0

    assert run("results", "--model", "fake") == 0
    res = Path("results/results_fake.md").read_text()
    for heading in ("SQ1", "McNemar", "SQ2", "Wilcoxon", "kappa", "SQ3", "SQ4"):
        assert heading in res
    assert Path("results/per_finding_fake.csv").exists()

    assert run("report", "--model", "fake") == 0
    assert "Citation check" in Path("results/triage_report.md").read_text()
    assert run("show-prompt", ws[0].id) == 0


def test_bad_scores_are_rejected(tmp_path):
    from triage import scoring

    conn = register.connect(tmp_path / "r.db")
    conn.execute("INSERT INTO blind_key VALUES ('S1', 1, 'run', 'f', 'B')")
    sheet = tmp_path / "s.csv"
    sheet.write_text("blind_id,correctness,evidence_support,remediation,claims_total,claims_unsupported,error_types\n"
                     "S1,3,1,1,2,1,\n")
    with pytest.raises(ValueError):
        scoring.import_scores(conn, sheet)
    sheet.write_text("blind_id,correctness,evidence_support,remediation,claims_total,claims_unsupported,error_types\n"
                     "S1,1,1,1,2,3,\n")
    with pytest.raises(ValueError):
        scoring.import_scores(conn, sheet)
