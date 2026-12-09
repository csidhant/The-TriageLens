# Report outline (6,000 to 8,000 words)

A skeleton to write into, mapped to the marking criteria in proposal section 11.
Word counts are suggestions. Write it yourself; the viva will test it.

| Chapter | Words | Criterion it earns | What goes in | Evidence from the project |
|---|---|---|---|---|
| 1 Introduction | 600 | Aims and scope | Problem, main RQ, SQ1 to SQ4, H1 and H2, scope and exclusions | Proposal sections 2 to 4 |
| 2 Literature review | 1,500 | Literature review | Scanner accuracy, LLMs in pentesting, hallucination and grounding, ground truth; the gap | Proposal section 6, extended |
| 3 Requirements and design | 1,000 | Requirements, solution design, CyBOK | FR/NFR table with MoSCoW and test results; architecture; low-level design; CyBOK mapping | `docs/design_decisions.md`, schema, prompt text |
| 4 Implementation and testing | 1,000 | Implementation and testing | Lab build, parsers, register, checker, harness; pytest and coverage; screenshots | `pytest --cov` output, `lab/VERSIONS.md` |
| 5 Evaluation method | 700 | Analysis and critical thinking | Dataset, labelling criteria, conditions, runs, metrics, tests, threats to validity | `docs/labelling_criteria.md`, `docs/scoring_guide.md`, the freeze hash |
| 6 Results | 1,200 | Analysis and critical thinking | SQ1 to SQ4 tables, H1 and H2 outcomes, error taxonomy | `results/results_<model>.md` |
| 7 Discussion | 800 | Analysis, evaluation | What the results mean, limits, comparison with the literature | |
| 8 Evaluation and reflection | 500 | Evaluation and learning | What went well, what slipped, what you would change; project management | `docs/project_log.md`, risk register |
| 9 Conclusion and future work | 300 | Aims and scope | Answer to the main RQ; attack chains and second model as future work | |
| References | n/a | Referencing | UWE Harvard, every source checked | |
| Appendices | n/a | | Prompt text, labelling criteria, scoring guide, AI-use declaration | |

## Requirements table to report (fill the Result column)

| ID | Priority | Test | Result |
|---|---|---|---|
| FR1 | Must | `triage import-zap` prints matching counts | |
| FR2 | Must | `tests/test_burp_parser.py` | |
| FR3 | Must | `tests/test_dedup.py`; merge count from `triage build-set` | |
| FR4 | Must | Hash in `docs/project_log.md` before first run | |
| FR5 | Must | Every output validated (`valid` column) | |
| FR6 | Must | `tests/test_checker.py` planted errors | |
| FR7 | Must | Runs table fields filled (`tests/test_pipeline.py`) | |
| FR8 | Should | `triage export-blind` sheet has no condition column | |
| FR9 | Should | `triage report` for one full run | |
| FR10 | Could | Second results table | |
| NFR1 | Must | `tests/test_safety.py`; `netstat` during a run shows Ollama on 127.0.0.1 only | |
| NFR2 | Must | `tests/test_safety.py`; ZAP container on the internal network only | |
| NFR3 | Must | Rebuild with `lab.ps1 up` and rerun on a clean machine | |
| NFR4 | Should | `pytest --cov` at least 80% on parsers and checker | |
| NFR5 | Should | Timed full run under 12 hours | |
