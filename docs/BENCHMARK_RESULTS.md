# Benchmark results: detection accuracy

How well did the scanner, and the AI on top of it, find real vulnerabilities on a test site with a known answer key?
Every number and chart below comes from the stored run in `data/evaluation.db`.
Run `scripts/make_charts.py` to redraw the charts from the database; nothing is typed in by hand.

In the dashboard, open **Detection accuracy** in the sidebar. The page has the same charts, every one of the 200 test cases, and the run history.

![Headline numbers](img/detection-headline.svg)

## The run at a glance

| | |
|---|---|
| Run | #1, plan `benchmark-1.2-s200-v1` |
| When | 2026-12-09, 05:13 to 06:21 UTC (1 h 8 min) |
| Target | OWASP Benchmark 1.2 (Java), lab container on `https://127.0.0.1:8443` |
| Test cases | 200: 5 categories × (20 vulnerable + 20 safe), drawn with seed 2026 |
| Answer key | OWASP `expectedresults-1.2.csv`, frozen with sha256 `fc7540a0…27b5de53` before the run |
| Matching rules | Written down before the run: [preregistration_detection.md](preregistration_detection.md) (sha256 `22cfa217…`) |
| Scanner | ZAP 2.17.0, default policy, all active rules, all confidences |
| AI | qwen3.5-9b, prompt rag-2.0, temperature 0.2, knowledge snapshot `af32cfcb…`, lab-specific knowledge excluded |
| Not run | Burp: Burp Community has no scanner and no Pro licence is available |

## How sure are these numbers?

Each rate comes with a 95% Wilson confidence interval: the range the true rate plausibly falls in, given only 200 test cases.

| Measure | Value | 95% CI | Counts |
|---|---:|---|---|
| Recall | 44.0% | 34.7–53.8% | 44 of 100 vulnerable cases found |
| Precision | 91.7% | 80.4–96.7% | 44 of 48 reports were real |
| False-positive rate | 3.8% | 1.5–9.5% | 4 false alarms against 104 negatives |
| Accuracy | 70.6% | 64.0–76.4% | 144 of 204 outcomes right |

With 20 cases per category, a category's recall is only known to within about ±20 points (0 of 20 still allows up to 16%).

## What happened to the 200 test cases

<p>
<img src="img/detection-confusion.svg" width="45%" alt="44 found, 56 missed, 4 false alarms, 100 left alone">
<img src="img/detection-by-category.svg" width="53%" alt="Results by category">
</p>

| Category | Found | Missed | False alarms | Recall |
|---|---:|---:|---:|---:|
| Insecure cookie | 20 | 0 | 0 | 100% |
| Command injection | 12 | 8 | 0 | 60% |
| Cross-site scripting | 12 | 8 | 1 | 60% |
| SQL injection | 0 | 20 | 3 | 0% |
| Path traversal | 0 | 20 | 0 | 0% |
| **All** | **44** | **56** | **4** | **44%** |

- ZAP found every insecure cookie, but **no** SQL injection or path traversal. This run does not show why; it only records what ZAP reported.
- All 4 false alarms are alerts that matched no test case (SQL injection or XSS reported on path-traversal pages). The registered rules count them as false alarms, so FP + TN is 104, not 100.
- ZAP also raised 1,234 alerts outside the five categories (headers, cookies, error pages and similar). They are listed but not scored.

## Did the AI change anything?

![AI classes](img/detection-ai-classes.svg)

![All systems compared](img/detection-systems.svg)

- The AI looked at the 48 reported locations and called 25 *Potential* and 23 *Needs Manual Verification*.
- It called **none** a false positive, so it removed nothing, and the three systems scored **exactly the same** on every item.
- Paired test (H6, framework with AI against ZAP alone): 0 items differ either way, exact McNemar p = 1.0. **No effect**.

What this means: on this run the AI was **safe** (it hid no real bug) but **not useful as a filter**. Its value is in explaining and sorting findings for a person, not in deciding them.

## Limits

- One run, one scanner configuration, one model. The numbers describe this set-up, not ZAP or the model in general.
- 200 of the Benchmark's 2,740 cases, in 5 of its 11 categories.
- The Benchmark is a synthetic Java test suite; real applications differ.

## How to repeat it

```bash
make bench-up     # wait about a minute for the Benchmark to start
make zap-up
make start        # or: the model server must be reachable
```

Then, as an administrator: **Detection accuracy → Start a pre-registered run**. It takes about an hour. The page refuses to start if the Benchmark or ZAP is not running, and a new run never replaces an old one: every run stays in the history.

The run on 2026-12-09 15:40 UTC (#2) failed after a few seconds, because the Benchmark was not running (ZAP returned HTTP 500 when it tried to reach it). The start button now checks for this first.
