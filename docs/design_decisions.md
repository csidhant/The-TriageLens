# Design decisions (for the report and the viva)

Each decision links back to the proposal. Rewrite the reasons in your own
words once you agree with them; change the code where you don't.

| # | Decision | Why | Where |
|---|---|---|---|
| 1 | One alert instance = one finding before de-duplication | ZAP reports one alert type across many URLs; triage is per URL and parameter | `parsers/zap.py` |
| 2 | Evidence numbered E1..En, empty fields skipped | Gives the model stable IDs to cite and the checker something exact to test | `schema.number_evidence` |
| 3 | Bodies cut to 1,500 characters around the scanner's evidence string | Keeps prompts short; models use long contexts unevenly (Liu et al., 2024) | `schema.excerpt_around` |
| 4 | Use the `traditional-json-plus` ZAP report | The plain JSON report has no request or response, so condition C would have nothing to cite | `lab/plans/*.yaml` |
| 5 | Juice Shop on an `internal: true` network, published only on 127.0.0.1 through a proxy | No route out for the target; nothing else on the LAN can reach it | `lab/docker-compose.yml` |
| 6 | De-duplication key: method, path with IDs collapsed, parameter, CWE (alert name if no CWE); host dropped | Matches proposal FR3; merges ZAP and Burp copies of the same issue | `dedup.py` |
| 7 | Burp items linked with `link=` are labelling evidence and never shown to the model | Showing your verification response would hand the model the answer | `parsers/burp.py` |
| 8 | Burp items without `link=` become manual findings | Makes up a shortfall of genuine findings (proposal 8.1) | `parsers/burp.py` |
| 9 | Condition A is undefined for manual Burp findings | They have no scanner confidence; A is compared on ZAP findings only, and the n is reported | `parsers/zap.condition_a_verdict` |
| 10 | B and C share system prompt, model, temperature and output contract | The evidence is the only difference between conditions | `prompts.py` |
| 11 | Ollama `format: json` plus schema validation; one retry, then a recorded failure | Proposal 7.3: invalid output is never silently fixed | `evaluate.triage_one` |
| 12 | Checker collapses whitespace but keeps case and punctuation | Models re-flow line breaks; any other change is a changed quotation | `checker.py` |
| 13 | Labels frozen with a SHA-256 hash; evaluation refuses to run without it; working set locked after freezing | Labels cannot be influenced by model output (FR4) | `cli.freeze`, `evaluate.run`, `register.replace_working_set` |
| 14 | Majority verdict of 3 runs; no majority counts as uncertain | One verdict per finding for paired tests | `metrics.majority` |
| 15 | Uncertain verdicts count as wrong in accuracy and are reported as an abstention rate | Avoids rewarding a model that refuses to decide | `metrics.classification` |
| 16 | Positive class for precision and recall is false_positive | The task is spotting scanner false positives | `metrics.classification` |
| 17 | H1 is tested on the manual claim rates, not the checker's | B has no evidence to cite, so the checker's rate for B is near zero by construction | `results.py` |
| 18 | McNemar exact (binomial) test for B vs C accuracy | Paired binary outcomes on the same findings; exact test suits small discordant counts | `metrics.mcnemar_exact` |
| 19 | Wilcoxon signed-rank with rank-biserial r as effect size | Paired, non-normal per-finding rates | `metrics.wilcoxon_signed_rank` |
| 20 | Percentile bootstrap (10,000 resamples, fixed seed) for CIs | No distributional assumption; reproducible | `metrics.bootstrap_ci` |
| 21 | Blind sample: 30 findings stratified by label, repeat 1 of B and C, shuffled | Proposal 8.2; same findings in both conditions so the comparison is paired | `scoring.export_blind` |
| 22 | Pilot runs are flagged and excluded from results | The Week 6 pilot exists to fix defects, not to produce results | `register.outputs` |
| 23 | LLM client refuses any non-loopback server unless a host-only address is listed | NFR1: evidence never leaves the laptop | `safety.assert_local_llm` |
