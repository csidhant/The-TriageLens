# Pre-registration: detection accuracy (Module 6)

*Written by Claude Code, AI assistant, on 2026-12-09, before any detection run. The machine-readable
version is `src/triage/evalv2/prereg.py` (spec `benchmark-1.2-s200-v1`) together with the matching rules
in `src/triage/evalv2/match.py`. Every run stores the spec and the sha256 of match.py
(`rules_sha256`). Changing either one means registering a new spec with a new id.*

## Question

This is detection accuracy: did a system find the real vulnerabilities and leave the known-safe
locations alone? It is a different question from triage accuracy (given a reported finding, did the AI
judge it correctly?). The two are reported on separate pages and never mixed.

Hypothesis H6 (plan p. 7): "Framework with AI has a lower false-positive rate than ZAP alone, at no more
than a 10-point loss in recall." Test: a paired comparison on the same ground truth. The exact McNemar
test on per-item correctness is reported next to the FPR and recall of both systems. Per-category
results have small counts, so they are reported as counts, without significance tests.

## Ground truth

- **Source.** OWASP Benchmark 1.2 (Java), from the image
  `owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908`
  (BenchmarkJava commit 00bcf97).
- **Labels.** OWASP's own `expectedresults-1.2.csv` (sha256 `1809f6a6…78e1`). Neither the student nor
  Claude wrote any label.
- **Requests.** OWASP's `data/benchmark-crawler-http.xml` (sha256 `64c98d5b…3d40`).
- **Subset.** 5 categories (sqli, xss, cmdi, pathtraver, securecookie), 20 vulnerable and 20 safe cases
  in each, 200 items in total. Cases were drawn with
  `random.Random(f"2026:{category}:{0|1}").sample` over the cases sorted by name
  (`triage gt-build-benchmark`).
- **File.** `data/groundtruth/owasp-benchmark-1.2/benchmark-1.2-s200.csv`, sha256
  `fc7540a04c14e0976062aa627172cf4f06a0440d05ee9091024c546327b5de53`. It is frozen into
  `data/evaluation.db` with `triage gt-freeze`, and the tables refuse later changes. A run refuses to start
  unless the file, the database and the spec hold the same hash.
- **Not used.** DVWA. Its labels would have to be written and reproduced by hand, twice, which is the
  student's work. Juice Shop v1 has no safe locations, so it has no true negatives; its 50 findings stay
  in the triage study.

## Systems

| System | Definition |
|---|---|
| ZAP | ZAP's findings at every confidence. |
| Framework without AI | ZAP plus built-in findings. The matching rules de-duplicate them. |
| Framework with AI | The framework's findings minus those the AI pipeline classes False Positive. Likely, Potential and Needs Manual Verification stay reported, and so does any finding the AI did not analyse. The AI judges each distinct (category, endpoint, parameter) once, on one representative finding (highest severity, then confidence, then lowest id). |
| Burp | Not run. Burp Suite Community has no scanner, and no Burp Pro licence or export is available. The plan says to drop the row rather than use manual Burp items. |

## Scan configuration

- **Target.** The lab container behind `https://127.0.0.1:8443/`. It is on the allowlist and pinned to
  127.0.0.1.
- **Seeding.** One normal request per item, built as the Benchmark crawler builds it: a GET with the query
  when the case has query inputs, otherwise a form POST, plus the case's headers and cookies with OWASP's
  benign default values. These requests are sent through ZAP. There is no spider.
- **ZAP.** Version 2.17.0, fresh session, default active policy at default strength and threshold, 4
  threads per host, no delay. Injection targets are ZAP's defaults plus cookies (4) and headers (8), with
  headers scanned on every request, because the Benchmark puts inputs in headers and cookies. These options
  are restored after the run. The active scan stops after 6 hours at most.
- **Built-in checks.** All checks, on the item URLs, GET only.
- **AI.** Model qwen3.5-9b, prompt rag-2.0 (frozen), k = 3 knowledge records, knowledge snapshot
  af32cfcb… with dvwa and juice-shop records excluded, temperature 0.2, seed 1000, context 8192. The AI's
  class can never be Confirmed.

## Matching rules (match.py)

- **Category.**
  - A finding's category comes from its ZAP rule or built-in check. If that is "other", the category
    comes from `normalise.category_for(name, CWE, rule)`.
  - Mapping: sqli→sqli, xss→xss, command_injection→cmdi, path_traversal→pathtraver.
  - cookies→securecookie applies only to a missing Secure flag (ZAP rule 10011 or CWE 614).
  - Everything else is unscored: it is listed, never counted.
- **Endpoint.** The path of the finding's URL must equal the item's path. The query and fragment are
  ignored.
- **Parameter.** For injection categories, the parameter must be equal, ignoring case. A finding with no
  parameter does not match. For securecookie, category and endpoint are enough, because the reported
  parameter is the cookie the page sets.
- **Outcomes.**
  - TP: a vulnerable item that a finding matches.
  - FN: a vulnerable item with no match.
  - FP: a safe item that a finding matches.
  - TN: a safe item with no match.
  - A scored finding that matches no item is also an FP, counted once per distinct
    (category, endpoint, parameter). Cross-category findings at a Benchmark endpoint fall here, and their
    number is shown separately.
- **Formulas.** As the supervisor gave them. A zero denominator is shown as "n/a" with the reason.

## What happens after the run

No change to the subset, the rules, the prompt or the knowledge base. The results are reported as they
come out, including a null or negative result for H6.
