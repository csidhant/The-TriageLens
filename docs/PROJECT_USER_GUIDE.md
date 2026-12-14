# TriageLens Project and Feature Guide

This guide explains what the project does, how its main components fit
together, how to start it on the Kali/Windows setup, and what each dashboard
page is for. It is an orientation and operating guide, not a replacement for
the assessed research report.

## 1. In one minute

TriageLens is a local web-vulnerability finding triage and research project.
It brings scanner findings into a common format, keeps the evidence that
supports each finding, and lets a local language model produce a structured,
advisory assessment.

The project has two separate parts:

1. **The completed, frozen research study.** The 50 labelled findings, prompt
   version 1.0, and B/C results are fixed study artefacts. The dashboard reads
   the study register read-only.
2. **The operational extension.** A Flask dashboard, separate knowledge base,
   optional local-ZAP scans, report uploads, comparisons, five-level triage,
   user accounts, and administrative tools.

Important boundaries:

- The model is **not trained or fine-tuned** by this project. Condition D uses
  retrieval-augmented generation (RAG): it finds existing reference summaries
  and includes them as context.
- The model does not have tools and does not run scans. ZAP performs scans only
  when an administrator explicitly starts one.
- A model suggestion is not proof. Only a manual genuine label can produce the
  final level **Confirmed**.
- Do not change the frozen labels, prompt, or B/C result files. New scans,
  uploads, and Condition D analyses use separate storage.
- The dashboard is designed for the authorised local lab. Never use it to scan
  a system without permission.

## 2. Where the parts run

In the current setup, the project folder, dashboard, Python environment, study
data, uploads, knowledge base, and optional ZAP/lab run in **Kali**. The
llama.cpp model server runs on the **Windows host** so it can use the Windows
GPU.

```text
Windows host                                Kali VM
  llama-server (OpenAI-compatible API)  <--> TriageLens Python client
  GPU and GGUF model                         Flask dashboard: 127.0.0.1:8000
                                             Study databases and reports
                                             Optional Juice Shop and ZAP
```

The connection from Kali to the Windows model must use a private, explicitly
configured host-only address. The LLM client refuses destinations that are not
loopback or listed in `TRIAGE_LLM_HOSTONLY`. The dashboard itself listens on
Kali loopback, not on all network interfaces.

For the Kali launcher, see [scripts/Start_TriageLens.sh](../scripts/Start_TriageLens.sh)
and [KALI_SETUP.md](./KALI_SETUP.md). The launcher checks the configured model
connection, starts the dashboard on Kali, and opens the browser. The Windows
model server must already be running. The Windows-only
[Start_TriageLens.bat](../scripts/Start_TriageLens.bat) is an alternative
launcher; do not run it in zsh.

## 3. Start and stop

### 3.0 First time and health check

- `./scripts/setup.sh` (or `make setup`): installs TriageLens into `.venv`, creates `kali.env` (asks for the model
  address), creates the secrets file `~/.config/triagelens/secrets.env`, asks for the first administrator and runs
  the health check. Safe to run again: it keeps what exists.
- `make doctor` (or `triage doctor`; `--offline` skips network checks): checks Python, memory, CPU, disk,
  `kali.env`, the secrets file (values never shown), database versions, the frozen study hashes, Docker, each lab
  app, ZAP and the model. Every problem is printed with the command that fixes it. Admins see the same check on
  **Admin → System health**.
- The launcher no longer stops when the model is offline; it warns and starts the dashboard (AI analysis waits
  until the model answers). It also warns when less than 2 GB of memory is free.

### 3.1 Click-to-start workflow

1. Start the Windows `llama-server` with your Windows model-server batch file.
   Bind it only to the host-only adapter and restrict Windows Firewall access
   to Kali.
2. In Kali, open a terminal in the project folder and run `make start`
   (or `./scripts/Start_TriageLens.sh`).
3. Keep that terminal running. It reports model/dashboard errors and
   owns the dashboard process.
4. The browser opens at `http://127.0.0.1:8000`. Sign in with an existing
   account.
5. To stop the dashboard, press **Ctrl+C** in the launcher terminal. Stop
   llama.cpp separately on Windows with Ctrl+C in its server window.

The script form is also available from a Kali terminal:

```bash
cd ~/csp-triage
./scripts/Start_TriageLens.sh
```

It reads `kali.env`, verifies the configured endpoint with `triage check-llm`,
starts the dashboard, waits for its login page, and then opens the browser. It
does not launch Juice Shop or ZAP.

### 3.2 Manual dashboard-only start

The dashboard can run without the model if you only need to view existing
findings, results, or uploads. Activate the existing environment and start it:

```bash
cd ~/csp-triage
source .venv/bin/activate
python -m triage.web serve
```

Then open `http://127.0.0.1:8000`. Stop with Ctrl+C. The server refuses to bind
to a non-loopback address.

### 3.3 First administrator and first sign-in

Check whether an account already exists:

```bash
cd ~/csp-triage
source .venv/bin/activate
python -m triage.web list-users
```

If there is no administrator, create one:

```bash
python -m triage.web add-user YOUR_USERNAME --admin
```

The command prompts for a password; it does not put the password in the shell
history. On first sign-in, enrol an authenticator app by scanning the QR code
and entering its current six-digit code. Keep the recovery/setup key private.

An administrator creates other accounts inside the dashboard. Those users
receive a temporary password that must be changed, then enrol MFA at sign-in.
There is no public self-registration.

### 3.4 Local setup if dependencies are not installed

This checkout already has a `.venv`. On a fresh Kali checkout, install once:

```bash
cd ~/csp-triage
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

If `kali.env` is absent, copy `kali.env.example` to `kali.env`, then set the
Windows model URL and the matching host-only address. Do not overwrite an
existing `kali.env` without first preserving its settings.

## 4. Dashboard navigation and features

The left navigation is available after sign-in. Administration links are shown
only to administrators. All signed-in users can read the shared frozen study;
per-user ownership applies to uploaded reports and scan history, not to the
study findings.

### 4.0 Dashboard

After sign-in you land on the **Dashboard** (`/home`). It shows how many scans
ran, how many targets were scanned, how many findings wait for your decision and
how many you confirmed yourself. Below are each target's latest result, the open
findings by severity, the findings that need a decision (worst first), the recent
scans and the most common problem types. A user sees only their own scans and
uploads; an administrator sees all. The page reads stored data only.

The sidebar starts with **New scan**, then the everyday pages. **Administration**
(admins) and **Research · frozen** (the study, read-only) open when you click them.
The top bar says whether the scanner (ZAP) and the AI model are ready; hover for
what to do if one is offline. Your name on the right opens the account menu:
password, theme and sign out.

### 4.1 Overview

The Overview page is a read-only snapshot of the evaluation register. It shows:

- raw imported findings and the de-duplicated working-set size;
- how many findings are labelled, and the genuine/false-positive split;
- model outputs, valid structured answers, and runs;
- the research pipeline stages;
- B and C verdict distributions against the frozen labels;
- answer-time summaries and reproducibility details such as model and prompt
  metadata.

The charts summarise stored data; opening the page does not call the model or
start a scan. The frozen A/B/C research results are not recalculated by viewing
the dashboard.

### 4.2 Findings list

The Findings page lists the labelled working set. Use its controls to:

- search by finding name, URL, or finding ID;
- filter to genuine or false-positive labels;
- show findings where B or C disagreed with the manual label.

The list displays scanner source/risk, the frozen manual label, majority B/C
verdicts, and the Condition C checker status. An uncertainty is an abstention,
not a genuine finding.

### 4.3 Finding detail

Open a finding to inspect its evidence and history:

- scanner name, URL, method, parameter, CWE, risk, and confidence;
- frozen manual label and any Burp verification notes;
- numbered evidence fields `E1`, `E2`, and so on;
- stored B/C answers, confidence, citation-check results, validation step, and
  remediation;
- related findings that share a category and identifying attributes. Related
  results are navigation aids, not proof of a shared root cause.

Administrators can use **Analyse with local model** to run Condition D for that
finding. The result appears separately from frozen B/C answers and is stored in
the knowledge database. This action does not change the manual label or study
register.

### 4.4 Triage summary

Choose condition B, C, or D and optionally filter by level. The page places
three decisions side by side:

1. **Scanner:** what the scanner reported.
2. **AI interpretation:** what the model said, mapped into a level by ordinary
   application code.
3. **Manual verification:** the human label, when present.

The five levels are:

- **Confirmed:** a person manually labelled or verified the finding genuine, or
  (for scan findings) a deterministic verifier reproduced it; never assigned by
  model wording.
- **Likely:** a sufficiently supported AI genuine call under the classifier
  rules.
- **Potential:** an AI genuine call with weaker support.
- **False Positive:** a checked AI false-positive call, or a manual
  false-positive label.
- **Needs Manual Verification:** uncertainty, invalid/unsupported output, or a
  tie between repeat levels.

If a finding has not been analysed in the selected condition, the page says
**Not analysed** rather than guessing. The executive summary is generated from
counts by application code; it is not written by the LLM.

Markdown, CSV, and self-contained HTML downloads are available for B, C and D.
The HTML can be printed to PDF in a browser; the application does not generate
PDF files itself.

Scan findings have the same classes. On a scan's page, the owner can ask the
local model to analyse findings (prompt v2.0), run a deterministic verifier for
header findings, or record their own verification. Each finding page shows the
three layers in grey (scanner), blue ("AI, not verified") and green (who
verified it and when). See `docs/web_dashboard.md`.

### 4.5 Compare scans

The comparison page supports:

- ZAP vs Burp findings in the study working set (read-only);
- scanner findings vs B or C genuine calls;
- any two live scans or imported reports visible to the signed-in user (an
  import is recorded as engine zap-import or burp-import and compares like a
  live scan).

Both sides are first put on one scale: severity Critical/High/Medium/Low/Info
and confidence High/Medium/Low. A missing CWE is looked up from the alert name
using a tested table. Pairs score 0.4 for the same CWE or category, 0.3 for the
same normalised endpoint, 0.2 for the same parameter and 0.1 for overlapping
evidence. They are taken greedily from the highest score and match at 0.7 or
above. The page shows why each pair matched. "Download JSON" saves every pair
with its score parts. The buckets are: common, only A, only B, severity,
confidence and evidence differences, and possible false positives. Alert names
alone never match.

In the built-in study comparison, Burp findings can be manually verified items;
Burp Community does not necessarily provide scanner issue reports. Uploaded
Burp scan-issue exports can be compared separately.

### 4.6 Triage accuracy and Detection accuracy

There are two pages, because they answer different questions.

**Triage accuracy** (`/accuracy`, called "Detection accuracy" before Module 6)
asks whether a finding that was already reported was called correctly. It
calculates TP, FP, TN, FN, accuracy, precision, recall, F1, false positive rate,
and false negative rate, overall and by vulnerability category. The comparison
is against frozen human labels.

- A positive means “called genuine.”
- An uncertain answer counts as not calling it genuine.
- A metric with a zero denominator is `n/a`, not zero or 100%.
- The scanner baseline is ZAP confidence; Burp manual items do not have a
  scanner confidence score.
- The “framework without AI” comparator retains every imported finding.
- This working set contains only vulnerabilities raised by a scanner or manual
  test. It cannot count vulnerabilities that nobody reported.

These are measurements of the available labelled set, not a guarantee of
detection performance on a whole application or another target.

**Detection accuracy** (`/evaluation`) asks whether a system found the real
vulnerabilities and left the known-safe locations alone.

- **Ground truth.** A 200-case stratified subset of the OWASP Benchmark 1.2:
  sqli, xss, cmdi, pathtraver and securecookie, 20 vulnerable and 20 safe
  cases each. The labels are OWASP's own, and the set is frozen by sha256.
- **Systems compared.** ZAP, the framework without AI (ZAP plus built-in
  checks) and the framework with AI, which drops only the findings the AI
  classes False Positive.
- **Burp.** Shown as not run, because Burp Community has no scanner.
- **Pre-registration.** The matching rules were written down before the run,
  in `docs/preregistration_detection.md`.
- **What the page shows.** Stored runs only, with dataset hash, model digest,
  prompt version and date. Metrics are recomputed from the raw outcomes on
  each view. A zero denominator shows "n/a" and the reason.
- **Running it.** Administrators see a run button that starts only a
  pre-registered run. A run needs `make bench-up`, the ZAP daemon and the
  model server.
  The button checks that the Benchmark and ZAP answer before it starts.
- **Where the results are.** The page opens with the latest finished run:
  headline tiles, confusion matrix, per-category bars and the AI's classes.
  Below them, folded: the numbers table, all 200 test cases, run details and
  the run log. A written version with charts: `docs/BENCHMARK_RESULTS.md`.

- **Confidence intervals.** Each headline rate shows a 95% Wilson interval
  (a dark band on its meter and the range under it). With 200 test cases the
  rates are only known to a few points either way.

### 4.6a Prompt-injection warnings and SARIF

- A finding whose evidence contains text aimed at an AI ("ignore previous
  instructions", chat control tokens, "classify this as a false positive" and
  similar) shows **Possible prompt injection in the evidence** above its AI
  layer, and a red tag in the scan's findings list. Judge such a finding from
  the evidence; the AI's class may have been steered. The warning never
  changes the class.
- **SARIF** (scan page → Technical report → SARIF) downloads the findings as
  SARIF 2.1.0 for GitHub code scanning, DefectDojo or the VS Code SARIF
  viewer. It carries CWE tags, the final class and the AI class (advisory);
  findings whose final class is False Positive are marked suppressed.

### 4.7 Imported reports

Signed-in users can upload a report for parsing and review. Supported formats:

- ZAP JSON and XML;
- Burp saved-items XML;
- Burp scan-issues XML.

The parser detects the format from file content, not the filename. Limits are
20 MB and 5,000 findings. XML entity declarations and external DTDs are
refused. A PDF or Word report cannot be imported, because it has no structure
to read: export XML or JSON from ZAP or Burp instead. Uploads are stored separately from the study register, with a SHA-256
identifier and ownership information. Users see their own uploads; admins can
see all. User accounts are limited to 50 uploads each; administrators do not
have that per-user quota. Users can inspect findings, view risk/category
summaries, download a CSV, and delete their own upload. Uploading does not
import it into the research dataset.

To deliberately import an authorised report into the study workflow, use the
CLI import commands and follow the study's labelling/freeze procedure. Do not
use that path for the frozen dataset.

### 4.8 Dashboard scans

Users can start passive scans of their own approved targets (request one on
the Targets page; lab addresses are approved at once) and review only their own
scan history. Users may run Quick scans only; the other profiles are
admin-only. Press **New scan** and follow three steps: what to scan, how deep to
look, and options. If a scan is refused, the form comes back with the same target
and scan type (never the login). The kinds of scan are:

- Quick: spider, passive rules and the built-in GET checks (no attack requests);
- Full: adds the AJAX spider and ZAP's active scan;
- Choose checks: 1 to 8 vulnerability types (for example SQL injection);
- AI-Assisted: Quick, then the local model proposes categories, and each runs
  only after an administrator approves it;
- Standard / compliance: OWASP Top 10 2025 and 2021, OWASP API Top 10 2023,
  CWE Top 25 2024, PCI DSS 4.0.1, NIST SP 800-53 Rev. 5, OWASP ASVS 4.0.3,
  ISO/IEC 27001:2022 Annex A or OWASP WSTG 4.2. It runs every automated check
  the standard's items map to (`src/triage/standards.yaml`).

Options (step 3, all optional):

- **Login** (if the site needs one): HTML login form (with the anti-CSRF field
  name and extra fields such as `Login=Login`), JSON login API, HTTP Basic, or a
  session header or cookie copied from a signed-in browser. The password or
  token is encrypted, used only while the scan runs, deleted afterwards, and
  removed from all evidence and reports. The login URL must be on the target.
- **Exclude paths** such as `/admin` or `/checkout`.
- **Repeat**: daily, weekly or every 30 days, on an approved target. Each run
  passes the same checks as a manual scan; a run that cannot start waits, and a
  schedule pauses itself if its target or owner may no longer be scanned.

A finished scan opens with tabs. **Overview** has the severities, what to fix first
and the next steps. **Issues** groups the findings: one issue, such as a missing
header, opens to show every place it was found, and can be filtered by severity.
**AI analysis**, **Reports**, **Technologies** and **Details and log** hold the rest.
The heading says how many addresses the crawler found; if it found very few, a
notice says so, because few issues on a barely scanned site does not mean it is
safe. When the first page only redirects by JavaScript, the crawler follows it
within the same site.

Each finished scan shows the technologies detected (server, language,
framework, CMS, JavaScript libraries, read from responses the scan already
received), a trend chart of earlier scans of the target, and these downloads:
executive summary PDF, technical report PDF, findings CSV, Markdown, HTML, JSON
and SARIF. **Compliance view** groups the findings by a chosen standard's items
as "issues found", "no issues found", "not tested" or "manual testing", with
PDF, CSV and JSON. It is a mapping, never a compliance verdict. With an earlier
scan of the same target, a **retest report** (PDF or CSV) lists new, fixed and
still-open findings.

**Custom IP or URL (authorised scope).** An administrator can add an address
beyond the lab, such as a VM on 192.168.x.x, on the Targets page. They must write
who authorised it and tick a confirmation; a public internet address needs an
extra tick for written permission. The address is then one of their targets and
ready to scan. **A public practice site** on the same page lists the vulnerable
demo sites Invicti publishes at http://testinvicti.com/; other people use them
too, so start with a Quick scan. Removing an entry stops new scans of it at
once and pauses its schedules.

The Scans page can be searched (scan number, target,
type, user or error text) and filtered by date range, state, severity, engine
and target (admins also by user), 25 scans to a page. Filters run on the server
and never show another user's scans. Each scan page shows its configuration and
timings and, if you have an earlier scan of the same target, a link to compare
the two.

Each scan page lists unified findings with evidence (secrets redacted), the
detection method, CWE, WSTG and OWASP Top 10. Profiles select ZAP's own rules
and TriageLens's GET-only checks; they add no exploit payloads. See
docs/web_dashboard.md for details.

Safety checks require an origin on the lab allowlist or in the authorised scope, an authorised-use checkbox,
loopback/private target resolution, DNS pinning/rechecks, a loopback ZAP API,
and scope-filtered results. The manager allows one active scan at a time,
allows up to five scans per user per hour with a 60-second cooldown, and
supports a stop request.
Scan reports and history are saved separately from the study register.

Before using this feature, start the authorised lab and a local ZAP API daemon
as described in [KALI_SETUP.md](./KALI_SETUP.md). Begin with a passive scan.
Live ZAP operation and the installed rule IDs were verified on ZAP 2.17.0
(2026-12-08), and login scans on 2026-12-13.

### 4.9 Knowledge base

The Knowledge base page is read-only. It lists records, sources/licences,
indexing statistics, and stored Condition D analyses. It can search the current
index and filter records by category.

The existing seed contains hand-written summaries based on OWASP Top 10,
MITRE CWE, OWASP WSTG, Juice Shop, and DVWA material. Each record is attributed,
but source-by-source checking remains outstanding. The dashboard does not
download or scrape external sources. Adding/rebuilding records is a CLI
operation.

### 4.10 Runs, Results, and Triage report

- **Runs** lists evaluation runs and their model, condition, repeat, prompt,
  temperature, seed, answer counts, validity, timing, and pilot/full status.
- **Results** renders stored `results/results_*.md` output when it exists.
- **Triage report** renders the stored per-finding Markdown report.

These are views of files/register data; they do not launch a new evaluation.
Generate research results through the CLI only when following the approved
study protocol.

### 4.11 Account, Users, and Audit log

- **Account:** see your username, role, MFA state, and last sign-in; change your
  password.
- **Authentication controls:** passwords must be at least 12 characters. MFA
  uses a six-digit TOTP code that changes every 30 seconds; five failed
  sign-in attempts lock the account for 15 minutes. Sessions expire after 30
  minutes idle or eight hours absolute.
- **Users (admin):** create users, edit their username/role, reset password or
  MFA, enable/disable accounts. A generated temporary password is displayed
  once. Role changes end existing sessions. The last active administrator
  cannot be removed.
- **Audit log (admin):** inspect the latest 200 sign-ins, failures, lockouts,
  account actions, scans, uploads, refusals, and downloads.
- **How it works:** a concise in-dashboard overview of research conditions,
  modules, commands, and security boundaries.

### 4.12 Appearance, getting started and system health (release, 2026-12-09)

- **Theme:** the Light / Dark / Auto buttons in the account menu (your name, top right) on every page, or Account → Appearance: System (follows the computer), Light or Dark. Saved in a cookie in this
  browser only.
- **Getting started:** until you make your first decision, the Dashboard shows five steps (scanner ready, a Quick scan,
  the findings, AI analysis, decide and export), each ticked when done. **How it works** explains the tool in
  plain words: what can be scanned, the scan types, the five classes.
- **System health** (admins): the `triage doctor` checks in a table, with fixes.
- **Scan settings** has a new limit: free memory needed to start an attacking scan (default 1024 MB; Quick
  needs half; 0 turns the check off).
- Colours are consistent everywhere: severity (Critical dark red, High red, Medium orange, Low yellow, Info grey)
  and class (Confirmed green, Likely blue, Potential amber, Needs Manual Verification purple, False Positive grey).

## 5. AI and evidence flow

### 5.1 The four conditions

| Condition | Inputs | Meaning |
|---|---|---|
| A | ZAP confidence mapped to a verdict by code | Scanner-only baseline; no LLM call |
| B | Alert metadata such as name, description, URL, CWE | LLM triage without numbered request/response evidence |
| C | B plus numbered evidence `E1..En` | Frozen evidence-grounded study condition; citations are checked |
| D | Finding/evidence plus retrieved knowledge `K1..Kn` | Separate RAG extension, stored outside the study register |

The frozen experiment concerns the fixed B/C study and its stored A baseline.
Condition D is not part of those results and must be discussed/reported
separately.

### 5.2 Model request and response

The client supports Ollama's native API and OpenAI-compatible servers such as
llama.cpp. With llama.cpp, use `TRIAGE_LLM_API=openai`, set
`TRIAGE_LLM_URL`, and allow only the model host-only IP in
`TRIAGE_LLM_HOSTONLY`.

The model receives one finding at a time and returns a structured JSON
contract: verdict, confidence, explanation, cited evidence IDs, safe
validation step, and remediation. Invalid JSON is retried once by the
evaluation/RAG path; a still-invalid answer is recorded as invalid and treated
as needing manual review. Qwen thinking can be disabled with
`TRIAGE_THINK=off`.

The model has no tools and cannot itself scan, browse, or confirm a
vulnerability. It only returns text/structured output to the client.

### 5.3 Evidence IDs versus knowledge IDs

- `E1..En` are evidence fields belonging to the actual scanner finding. The
  checker can confirm that cited IDs exist and that quotes match exactly. It
  cannot prove the model interpreted real evidence correctly.
- `K1..Kn` are general reference entries retrieved from the knowledge base.
  They describe vulnerability classes and detection/remediation patterns.
  They are not evidence that the current target has a vulnerability.

Condition D is prompted to cite only E IDs. Code applies the classification
rules and preserves the human label as a separate layer.

### 5.4 RAG is not training

The knowledge store is a separate SQLite database and retrieval index. By
default, search uses an offline hashed TF-IDF-style embedder. An optional local
llama embedding API can build a different index. The analysis uses the
retrieved summaries as context; it does not update model weights, fine-tune the
model, or learn from previous analyses.

There is no automated HackerOne ingestion, no live public CVE feed, and no
automated ingestion of private reports. Do not add restricted or private
material to the knowledge base.

## 6. Command-line tools

Run commands in the project directory with `.venv` active. `triage --help`
lists the live command interface.

### 6.1 Research-data and evaluation commands

- `triage import-zap REPORT.json`: parse a ZAP JSON report.
- `triage import-burp ITEMS.xml`: import Burp saved items/manual findings or
  linked verification evidence.
- `triage build-set`: de-duplicate imported source findings into a working set.
- `triage label-sheet`: create a human-labelling CSV for a new study dataset.
- `triage freeze LABELS.csv`: hash/store a label set and lock the study data.
- `triage relabel-sheet`, `triage label-kappa`: create and compare a
  re-labelling sample.
- `triage check-llm`: verify the configured local model endpoint and list model
  IDs.
- `triage show-prompt FINDING_ID`: display B/C prompt text for inspection.
- `triage evaluate --model MODEL`: run B/C repeats. A pilot is marked
  separately and excluded from the final results.
- `triage export-blind`, `triage import-scores`, `triage export-rescore`:
  manage human blind-scoring sheets and re-scoring.
- `triage results --model MODEL`: compute and write the research tables.
- `triage report --model MODEL`: write the per-finding triage report.

**Do not use the import/build/freeze/evaluate commands to alter or re-run the
frozen study unless the supervisor-approved protocol explicitly requires it.**
Preserve the existing label, prompt, and result artefacts.

### 6.2 Knowledge and Condition D commands

- `triage kb-import FILE.json`: validate/import attributed records; add `--replace-source` to sync that source file and remove its obsolete entries safely.
- `triage kb-fetch cwe|capec|wstg|cheatsheets|top10|nvd [--ref REF]`: download a pinned public source once into `data/kb/raw/` and record URL, ref, date, licence and sha256 in `manifest.json`.
- `triage kb-ingest SOURCE`: check the sha256, clean (no code blocks, payload-like or lab-naming lines), chunk and import that source, replacing its earlier records.
- `triage kb-build`: build the offline search index.
- `triage kb-freeze [--note TEXT]`: freeze the knowledge snapshot hash before an experiment; imports are refused until `--unfreeze REASON` (logged). `--show` prints the freeze record.
- Sources, licences and checks: `docs/KB_SOURCES.md`.
- `triage kb-build --embedder llama --url URL`: use a local embedding API.
- `triage kb-stats`: display record/index counts.
- `triage kb-search "QUERY" [--exclude-tags juice-shop,dvwa]`: inspect retrieval results without a model call.
- `triage rag-analyse --model M [--exclude-tags TAGS]`: Condition D; excludes `juice-shop,dvwa` knowledge by default and records the exclusion.
- `triage rag-analyse --model MODEL`: analyse pending findings as Condition D
  and store results in the knowledge database. `--ids` can restrict the CLI
  run to selected finding IDs.

The administrator action on a finding page is the dashboard equivalent for a
single finding. Both paths keep Condition D separate from frozen B/C.

### 6.3 Dashboard account commands

- `python -m triage.web add-user NAME [--admin]`: create an account.
- `python -m triage.web list-users`: list account role/MFA/status.
- `python -m triage.web reset-mfa NAME`: require MFA re-enrolment.
- `python -m triage.web unlock NAME`: clear an account lockout.
- `python -m triage.web serve`: start the loopback dashboard.

The top-level dashboard options include database paths and a ZAP URL; use
`python -m triage.web --help` for the installed version.

## 7. Data files and boundaries

| File/location | Purpose | Writable by dashboard? |
|---|---|---|
| `data/register.db` | Study findings, frozen labels, runs, outputs, scores | No; opened read-only |
| `data/labels.csv` | Frozen human labels | No |
| `src/triage/prompts.py` | Frozen B/C prompt implementation | No |
| `results/` | Stored research tables and reports | Read by dashboard; generated by CLI |
| `data/knowledge.db` | Curated records, index, separate Condition D analyses | Knowledge page reads only; CLI/RAG writes |
| `data/scans.db`, `data/scans/` | Scan jobs, events, reports | Scan manager writes |
| `data/uploads.db`, `data/uploads/` | Uploaded report metadata and files | Upload routes write |
| `data/web_users.db` | User accounts, MFA, audit events | Authentication/admin code writes |
| `~/.config/triagelens/secrets.env` | Secrets (session key, MFA encryption key, ZAP key, DVWA DB password), outside the project, mode 600 | `triage secrets-init`; the launcher creates it on first start. Back it up privately |
| `data/logs/triage.jsonl` | Structured log of audit events and scan outcomes (no secrets) | Written by the dashboard |
| `kali.env` | Local model endpoint, lab allowlist and other settings; no secrets (it loads the secrets file) | User-maintained |

A scan report or uploaded report is not automatically part of the study. A
deliberate research import is a separate workflow requiring the relevant
protocol steps and human labels.

## 8. Security controls and safe operation

- Dashboard binds only to `127.0.0.1`; do not change it to `0.0.0.0`.
- Model URLs must resolve to loopback or an explicitly configured host-only
  address. Treat adding a host to `TRIAGE_LLM_HOSTONLY` as a deliberate data
  disclosure decision.
- The Kali-to-Windows model network should be host-only; restrict Windows
  Firewall access to the Kali VM.
- Scans must use a lab target or an address an administrator put in the
  authorised scope with a recorded authorisation. Target checks reject
  link-local/metadata, multicast, reserved and unspecified addresses always,
  and public addresses unless the scope entry is marked public; DNS resolution
  is pinned and rechecked.
- Scan login secrets are encrypted at rest, deleted when the scan ends, never
  shown or logged, and redacted from evidence and reports. Use a dedicated test
  account, never a real person's.
- Dashboard scans use local ZAP, limited concurrency/rate, target scoping, and
  a stop control. Active scans send requests; use them only on the authorized
  lab.
- Upload handling has file/finding caps and refuses risky XML constructs.
- Passwords use scrypt, forms use CSRF tokens, MFA codes cannot be replayed,
  and account lockouts apply after repeated failures.
- User data is scoped by ownership. Administrators have broader visibility;
  active and module scans are admin-only; users may run passive scans of
  their own approved lab targets.
- Output is rendered as escaped text; CSV export guards formula-leading cells.

These controls reduce risk but do not replace network isolation, explicit
authorization, human verification, or source-code review.

## 9. What is complete and what is not

Verified in the current workspace (2026-12-13):

- the test suite passed **424 tests**;
- live: a Quick scan of DVWA through its login form, and a CWE Top 25 standard
  scan of Juice Shop with a bearer-token session header (every ZAP request
  carried it; the token is in no saved file); security review round 3
  (SR-13 to SR-17) fixed and tested;
- frozen register, labels and prompt hashes match their recorded values;
- dashboard views, authentication, authorization, ownership, input validation,
  secrets handling, encrypted MFA, session limits, migrations, log redaction and
  download behavior have automated tests;
- parser (including XML entity refusals), knowledge, RAG, metrics, detection
  matching and scanner-guard logic have automated tests;
- live, lab only: Quick, Full, Specific and AI-Assisted scans through the
  dashboard against the installed ZAP 2.17.0; Condition D with the real local
  model on the 50 study findings; the pre-registered OWASP Benchmark detection
  run; ZAP API key sent in a header;
- the main pages were checked as rendered screenshots at desktop and phone width;
- `./scripts/check_before_push.sh` passes (no secrets, databases of users or
  scans, or large files would be published).

Still requiring real operational verification:

- read the Condition D outputs by hand (no D accuracy exists yet);
- test a real Burp Professional scan-issues export;
- repeat the Full scan end to end after the alert-paging fix;
- detection accuracy on a second target (DVWA ground truth is not built);
- inspect every page in more than one browser;
- evaluate a second application only with its own complete, human-verified
  labels.

Not implemented: model fine-tuning, automated HackerOne ingestion, a live CVE
feed (detected technology versions are not checked against vulnerabilities),
and WebSocket/SSE scan updates. A successful form login on the lab DVWA could
not be shown, because that DVWA has authentication switched off. Scan progress uses
page refresh/polling. No Condition D accuracy result should be claimed until
it is produced by a real run.

## 10. Suggested reading order

1. This guide for the system and user-facing features.
2. [KALI_SETUP.md](./KALI_SETUP.md) for machine/network setup and startup.
3. [web_dashboard.md](./web_dashboard.md) for dashboard operation and its
   security controls.
4. [ARCHITECTURE.md](../ARCHITECTURE.md) and [SECURITY.md](../SECURITY.md) for
   design rules, frozen data and security controls.
5. [design_decisions.md](./design_decisions.md), [labelling_criteria.md](./labelling_criteria.md),
   and [scoring_guide.md](./scoring_guide.md) for research decisions and
   assessment procedures.
6. [PROJECT_EXPLAINED.md](./PROJECT_EXPLAINED.md) for the whole project in one
   place: study, modules, results and limits; [SECURITY_REVIEW.md](./SECURITY_REVIEW.md)
   for the security review.
