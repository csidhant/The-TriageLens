# Results: qwen3.5-9b

Prompt version 1.0, temperature 0.2, model digest `sha256:2CA636D9E81D`, labels sha256 `18dc8666a5f34f86`.

Labelled findings: {'genuine': 15, 'false_positive': 35}. Accuracy uses the 50 genuine or false-positive findings; unverifiable ones are excluded.

## SQ1: triage accuracy

| Condition | n | Accuracy (95% CI) | Abstained | FP precision | FP recall | Macro-F1 |
|---|---|---|---|---|---|---|
| A | 44 | 50.0% [36.4%, 63.6%] | 0.0% | 91.7% | 34.4% | 0.500 |
| B | 50 | 24.0% [12.0%, 36.0%] | 66.0% | 100.0% | 25.7% | 0.335 |
| C | 50 | 30.0% [18.0%, 44.0%] | 0.0% | 50.0% | 14.3% | 0.293 |

A = ZAP confidence (ZAP findings only), B = ungrounded, C = grounded. LLM verdicts are the majority of the repeats.

### Confusion matrices (rows = true label)

**A**

| true \ predicted | genuine | false_positive | uncertain |
|---|---|---|---|
| genuine | 11 | 1 | 0 |
| false_positive | 21 | 11 | 0 |

**B**

| true \ predicted | genuine | false_positive | uncertain |
|---|---|---|---|
| genuine | 3 | 0 | 12 |
| false_positive | 5 | 9 | 21 |

**C**

| true \ predicted | genuine | false_positive | uncertain |
|---|---|---|---|
| genuine | 10 | 5 | 0 |
| false_positive | 30 | 5 | 0 |

### H2: B vs C accuracy (paired)

McNemar exact test on 50 findings: B right only = 9, C right only = 12, p = 0.664, odds ratio (C vs B) = 1.32. Accuracy difference C minus B = 6.0% (95% bootstrap CI [-12.0%, 24.0%]).

## SQ2: unsupported claims

### Automatic (citation checker, all outputs)

| Condition | Outputs | Valid | With a checker failure | Mean failure rate per finding |
|---|---|---|---|---|
| B | 150 | 150 | 20/50 findings | 14.3% |
| C | 150 | 150 | 4/50 findings | 1.4% |

The checker only sees citations and quotations. Condition B has no evidence to cite, so its automatic rate is not comparable; H1 is tested on the manual rates below.

### Manual (blind sample)

| Condition | Outputs | Unsupported / all claims | Correctness (0-2) | Evidence support (0-2) | Remediation (0-2) |
|---|---|---|---|---|---|
| B | 30 | 45/96 (46.9%) | 0.80 | 1.03 | 1.33 |
| C | 30 | 23/132 (17.4%) | 0.73 | 1.57 | 1.23 |

**H1** Wilcoxon signed-rank on per-finding unsupported-claim rates, B vs C, n = 30 (27 non-zero differences): p = <0.001, rank-biserial r = -0.94 (negative means C has fewer unsupported claims). Method: scipy.stats.wilcoxon.

### Error taxonomy (manual sample)

| Error type | B | C | Total |
|---|---|---|---|
| fabricated_evidence | 27 | 9 | 36 |
| overconfident | 4 | 17 | 21 |
| wrong_class | 1 | 0 | 1 |
| wrong_remediation | 6 | 8 | 14 |

### Intra-rater agreement (re-score)

| Score | n | Cohen's kappa |
|---|---|---|
| correctness | 15 | 0.23 |
| evidence_support | 15 | 0.37 |
| remediation | 15 | 0.19 |

Target: 0.6 or above.

## SQ3: stability

| Condition | Findings | Same verdict in every repeat |
|---|---|---|
| B | 50 | 98.0% |
| C | 50 | 88.0% |

## SQ4: cost

| Condition | Median s per output | Mean s | Invalid JSON (after retry) | Needed a retry |
|---|---|---|---|---|
| B | 12.5 | 12.8 | 0.0% | 0.0% |
| C | 16.5 | 20.3 | 0.0% | 0.7% |

Record GPU memory from `nvidia-smi` during the run by hand; it is not measured here.
