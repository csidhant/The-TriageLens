# Web dashboard

A local, read-only dashboard over the evaluation register, with administrator-managed
accounts and multi-factor authentication (MFA). Added on 30 Nov 2026 at the supervisor's
request. It does not change the experiment: the register is opened read-only and the
results were frozen before it was built.

## Install (once, on Kali, inside csp-triage with the venv active)

    pip install "flask>=3.0" "qrcode>=7.4" "markdown>=3.5"

## First administrator

    python -m triage.web add-user sidhant --admin

You choose the password (at least 12 characters). MFA is set up at first sign-in.

## Start

    python -m triage.web serve

Open http://127.0.0.1:8000 in Firefox on Kali. Stop with Ctrl+C. The server refuses to
listen on any address except 127.0.0.1.

## Sign-in flow

1. Username and password.
2. First time only: scan the QR code with an authenticator app (Google Authenticator,
   Microsoft Authenticator, Aegis, 2FAS) and enter the 6-digit code.
3. Every later sign-in: password, then the current 6-digit code.
4. Users created by an administrator get a temporary password and must change it at
   first sign-in.

## Pages

| Page | Shows |
|---|---|
| Dashboard (`/home`) | The landing page after sign-in: scans, targets, findings that wait for a decision and findings you confirmed; each target's latest result; open findings by severity; the decision queue (top 6); recent scans; common problem types. A user sees only their own scans and uploads |
| New scan (`/scans/new`) | The three-step scan form: target, depth or security standard, options (login, repeat, skipped paths) |
| Scan (`/scans/<id>`) | Tabs: Overview, Issues (findings grouped by name, filter by severity), AI analysis, Reports, Technologies, Details and log. `?tab=issues` opens a tab directly |
| Targets | The sites you may scan with their latest result; admins add sites, pick a public practice site, approve requests and manage the authorised scope |
| Overview | Counts at each pipeline stage, verdicts against the frozen labels for B and C, cost per answer, the FR7 reproducibility record |
| Findings | The 50 labelled findings with B and C majority verdicts; filter by label or disagreement |
| Finding detail | Evidence E1..En, the frozen label and WSTG test, all six model answers, checker result, explanation, quotations, manual check and fix |
| Runs | Every run with model, prompt version, temperature, seed, counts and timing |
| Results | results/results_*.md (run `triage results` first) |
| Triage report | results/triage_report.md (run `triage report` first) |
| How it works | Conditions, code modules, commands and the security controls |
| Users (admin) | Create users, reset password, reset MFA, disable or enable |
| Audit log (admin) | Sign-ins, failures, lockouts and admin actions |

## Security controls

| Control | Implementation |
|---|---|
| Exposure | Loopback only (127.0.0.1) |
| Accounts | Created by an administrator only; no self-registration |
| Passwords | scrypt hashes (werkzeug); minimum 12 characters; temporary passwords must be changed |
| MFA | TOTP, RFC 6238 (30 s, 6 digits, HMAC-SHA1); one step of clock drift; used codes cannot be replayed |
| Brute force | 5 failed passwords or codes lock the account for 15 minutes |
| Sessions | Signed cookie, HttpOnly, SameSite=Strict; 30 min idle and 8 h absolute timeout; ended when password, MFA, role or status changes |
| CSRF | Token on every form |
| Browser | Content-Security-Policy with no scripts and no framing; X-Frame-Options DENY; no-store caching |
| Model output | Escaped; raw HTML disabled in rendered reports, so model text cannot inject markup |
| Data | Register opened with SQLite mode=ro; accounts in a separate file (data/web_users.db) |
| Accountability | Audit log of security events |

## Admin commands

    python -m triage.web list-users
    python -m triage.web reset-mfa <name>
    python -m triage.web unlock <name>

## Tests

The whole suite (`python -m pytest -q`, 383 tests on 2026-12-09) covers the dashboard. tests/test_web.py (20 tests): RFC 6238 test vectors, replay refusal, password rules,
loopback-only start, HTML stripping, sign-in with MFA enrolment, password alone not
enough, wrong code refused, CSRF required, lockout, admin-created user forced to change
password, user refused admin pages, disabling a user ends the session, read-only
register, security headers, command-line user management, concise login-page content,
and per-finding admin-triggered Condition D.

## Files

    src/triage/web/__init__.py   app, routes, session and security headers
    src/triage/web/auth.py       accounts, passwords, TOTP, lockout, audit log
    src/triage/web/data.py       read-only queries on the register
    src/triage/web/__main__.py   command line (serve, add-user, ...)
    src/triage/web/templates/    HTML pages
    src/triage/web/static/app.css

## Scanner comparison and detection accuracy (added 2 December 2026)

Two read-only pages, both on the frozen working set.

- **Scanner comparison** (`/compare`). Module 4 rewrote it on 2026-12-08. Code: `src/triage/compare.py`, `src/triage/normalise.py`.
  - **What it compares:** ZAP vs Burp in the study register, the scanner vs the AI's genuine calls, or any two live scans or imports you can see.
  - **One scale:** both sides go onto one scale first (`normalise.py`): severity Critical, High, Medium, Low, Info; confidence High, Medium, Low. A CWE missing from the tool is looked up from the alert name, and each finding gets a category from `categories.yaml`.
  - **Score:** same CWE or same category 0.4, same normalised endpoint 0.3, same parameter 0.2, overlapping evidence string 0.1. Pairs are taken greedily from the highest score and count as a match at 0.7 or above. On a tie, the same CWE and then the closer name go first. A finding with no category is its own category: its rule ID, or its name. Alert names alone never match.
  - **Output:** the page shows each pair's score and why it matched, and **Download JSON** saves every pair with its score parts. The buckets are: common, only A, only B, severity differences, confidence differences, evidence differences, and possible false positives. Possible false positives are matched findings where one side has Low confidence, unmatched Low-confidence findings, and anything a tool marked "False Positive".
- **Triage accuracy** (`/accuracy`; called Detection accuracy until Module 6 renamed it, plan p. 4): TP, FP, TN, FN, accuracy, precision, recall, F1, false positive rate and false negative rate for the scanner (condition A), the framework without AI, and the framework with AI (B and C), overall and per vulnerability category, against the frozen labels. "Uncertain" counts as not calling a finding genuine. A metric with an empty denominator is n/a. Code: `src/triage/accuracy.py`.

Limit, shown on the page: the working set only holds findings that a tool raised, so vulnerabilities nobody reported are not counted. A full detection rate needs a list of every known vulnerability in the application (Juice Shop's challenge catalogue, or DVWA with its own frozen labels).

## Home, navigation and status chips (Module 8)

- Sign-in now lands on `/home` instead of the study Overview.
- The sidebar is grouped: Workspace (Home, Scans, Targets, Uploaded reports, Scanner comparison, Triage summary, Detection accuracy), Research · frozen (marked with a lock: Overview, Findings, Triage accuracy, Runs, Results, Triage report), Knowledge, Admin (admins only) and Help.
- The top bar shows chips: Model (reachable or not), ZAP (running or not), Study (v1 frozen, prompt v1.0) and the signed-in user with role and MFA state. The model and ZAP are probed with a 1 s timeout and the answer is cached for 30 s, so opening pages does not hammer either service. Tests never probe unless `STATUS_PROBE` is set.
- Severities from older scans stored as "Informational" are counted as Info.
- Home reads only stored data: it never calls the model or starts a scan.

## Knowledge base and retrieval (Module 1)

Separate from the frozen experiment. Nothing here changes the 50 labels, prompt v1.0 or the B and C results.

Commands (run from the project folder, with the venv active):

    triage kb-import data/kb/seed_standards_and_labs.json --replace-source  # sync this curated source pack
    triage kb-fetch cwe && triage kb-ingest cwe              # official sources (also: capec, wstg, cheatsheets, top10, nvd); see docs/KB_SOURCES.md
    triage kb-freeze --note "C vs D"                         # before an experiment: freeze the snapshot hash
    triage kb-build                                          # offline hashed TF-IDF index (--embedder llama --url http://127.0.0.1:8080 for semantic vectors)
    triage kb-stats
    triage kb-search "SQL injection in login"
    triage rag-analyse --model qwen3.5-9b                    # condition D, prompt rag-1.0, stored in data/knowledge.db only

Rules enforced in code: a record needs id, title, category, source, an http(s) source URL and a licence; private or restricted records are refused; the embedder must be local; evidence (E1..En) and knowledge (K1..Kn) are shown to the model separately; the model's answer is mapped to Likely, Potential, False Positive or Needs Manual Verification by code, and "Confirmed" is only set from a manual label. The register is never written to by retrieval or by condition D.

Every knowledge record has a `source_tag`: `juice-shop`, `dvwa` or `general`. A record that names a lab target must carry that target's tag, and text that looks like an exploit payload is refused. Condition D excludes the `juice-shop` and `dvwa` tags by default to reduce target-specific knowledge leakage (`triage rag-analyse --exclude-tags ...`, or `none`). The exclusion is part of the run id and is stored with every result, and the finding page shows it. The Knowledge page and `kb-search` still show the full knowledge base (`kb-search --exclude-tags` to preview what D can see). Long documents are stored as chunks (`ID#n`), and a search returns at most one chunk per document. The Knowledge page shows the snapshot hash (sha256 over all record ids, texts and tags); freeze that value before a Condition D experiment.

The seed pack holds short summaries written for this project from OWASP Top 10:2021, MITRE CWE, OWASP WSTG v4.2, Juice Shop and DVWA documentation. The Top 10 and WSTG links are version-pinned. CWE-613 is deprecated and replaced here by CWE-1462; CWE-693 is documented only as a broad, discouraged mapping, not as the specific CWE for a missing CSP header. The summaries carry no exploit payloads.

The index records a content revision. After changing or importing knowledge records, rebuild it with `triage kb-build`; search and Condition D refuse a stale index. `--replace-source` removes entries previously imported from that exact file if they are no longer in it, and refuses to replace the source if any incoming record is invalid. Condition D run identity also includes the knowledge revision and inference settings, so a changed corpus or run configuration does not silently reuse an older result.

The dashboard page `/knowledge` (add `--kb PATH` to `python -m triage.web` if
the file is elsewhere) lists records, searches them and shows how many
Condition D analyses exist. It opens the file read-only. Importing records and
rebuilding the index are CLI operations.

## Scans from the dashboard (Module 2)

Administrators can start any type of OWASP ZAP scan from the **Scans** page. Users can start **passive** scans of their own approved targets (pick one from the list) and see their own history and progress.

**Targets.** Request a target on the **Targets** page. A lab address (on the allowlist) is approved at once. Any other address is recorded as pending; an administrator can reject it, but cannot approve it while it is out of scope, so approval never widens what may be scanned. Requests and decisions are audited.

**Authorised scope (custom IP or URL).** On the Targets page an administrator can add an address beyond the lab allowlist (for example `http://192.168.56.10:8080/`), with a written authorisation and a confirmation tick. It must resolve to a private address unless the administrator also ticks "public internet address, written permission". Removing an entry blocks new scans at once and pauses its schedules. Adding and removing are audited.

**Login, exclusions, repeat scans, standards and reports.** See the scan form's folded sections and `docs/PROJECT_USER_GUIDE.md` section 4.8. Routes: `/scans/<id>/report?fmt=pdf|exec_pdf|csv|md|html|json|sarif`, `/scans/<id>/compliance?std=<key>&fmt=html|pdf|csv|json`, `/compare/retest?a=scan:N&b=scan:M&fmt=pdf|csv|json`, `POST /schedules/<id>` (pause, resume, delete), `POST /targets/scope`, `POST /targets/scope/<id>/revoke`. A background thread starts due repeat scans every 30 seconds (`TRIAGE_SCHEDULER=0` turns it off).

Set-up on the Kali machine (ZAP runs as a local daemon; the dashboard talks to it over loopback):

    # scripts/Start_TriageLens.sh starts the lab, DVWA (if configured), the ZAP daemon and the dashboard.
    # By hand: TRIAGE_ZAP_KEY is in kali.env; `make zap-up` starts ZAP 2.17.0 on 127.0.0.1:8090
    set -a; . ./kali.env; set +a; make zap-up
    python -m triage.web serve            # --zap-url and --scans-db are optional

Rules enforced in code (tests in tests/test_scans.py):

- The target must be a plain origin on the lab allowlist (`TRIAGE_LAB_ALLOWLIST`, default Juice Shop on port 3000) or in the authorised scope, with no credentials, query or fragment.
- The host name must resolve only to loopback or private addresses. Link-local (cloud metadata), multicast, reserved and unspecified addresses are always refused; public addresses only for a scope entry marked public.
- The resolved addresses are pinned at creation and checked again before every phase; a change stops the scan (DNS rebinding).
- The ZAP address must be loopback. ZAP runs with 2 threads, a context limited to the target origin, and a time limit per phase.
- One scan at a time. Administrators set the other limits on **Scan settings**, each kept inside safe bounds. The limits are: scans per user per hour (default 5) and per day (20), the cool-down (60 s), the longest a whole scan may run (3600 s), the per-phase limits, ZAP threads (2), and the active-scan delay per request (requests per second). Changes are audited.
- A target request needs the tick "I own this target or am authorised to test it", and so does every scan.
- Stop is checked on every poll and keeps the partial report. When the dashboard starts it marks jobs left unfinished by an earlier run as failed.
- Each job starts a fresh ZAP session, so a report holds only that job's alerts.
- Saved reports are filtered to the target origin. Starts, stops and refusals go to the audit log.
- Results go to `data/scans/scan-N.json` and `data/scans.db`, never to the
  study register. Importing a scan into a research register is only for a
  separately approved future dataset; do not import it into this frozen study.

Scan types (profiles) are described in the next section: Quick, Full, Specific, Custom and AI-Assisted.

Live checks (2026-12-08, ZAP 2.17.0, scratch databases, through the dashboard routes):
- Juice Shop: scans were started, stopped and restarted as admin, and a viewer ran a scan of an approved target. These ran before the Module 3 profiles existed, as "passive" scans.
- Quick on Juice Shop: 114 findings in 74 s. The built-in checks made 28 GET requests and found 13 of them.
- Specific SQL injection on DVWA: the log shows only rules 40018, 40019, 40020, 40021, 40022 and 40027, with all passive rules off. It stored 3 High findings in 276 s.
- AI-Assisted on Juice Shop with qwen3.5-9b: the model proposed directory listing and information disclosure. Both stayed pending.

- Full on Juice Shop: spider, AJAX spider, passive checks, ZAP default active policy and built-in checks finished in 986 s (124 findings; built-in checks made 33 requests). This run exposed a bug: only the first 400 of 667 ZAP alerts were read, and the active-scan SQL injection alert came after them. Results now page through all alerts; re-reading the same ZAP session gave 168 findings, including SQL Injection (High, confidence Low) on `/rest/products/search?q`.
- Module 4 import and compare: the Full session's traditional-json-plus and traditional-xml reports were uploaded (both accepted as `zap-import`, 45 findings each). JSON vs XML: 45 common (100%). Each source compared with itself: 100%. The live scan (before the fix) vs the JSON import: 39 common; the 6 found only in the import were the alerts the 400 cap had cut off. No cookie value appeared on the compare page.

## Scan profiles, categories and engines (Module 3)

Every scan runs one **profile**. Categories come from `src/triage/categories.yaml`. Each category lists its ZAP rule IDs, built-in checks, CWE, WSTG v4.2 and OWASP Top 10:2025 IDs, and a mode:

- **automated:** the checks can find it on their own.
- **partial:** the checks find some cases.
- **assisted-manual:** there is no automated check; the scan page points to the WSTG test.

| Profile | What runs | Who |
|---|---|---|
| Quick | Spider, all passive rules, all built-in checks. No attack requests | everyone (own approved targets) |
| Full | Spider, AJAX spider (headless Firefox, 3 min), all passive rules, active scan with ZAP's default policy, built-in checks | admin |
| Specific | One category: only its passive rules, its active rules (temporary scan policy) and its built-in checks | admin |
| Custom | 2 to 8 ticked categories, same rule as Specific | admin |
| AI-Assisted | Quick, then the local model proposes up to five categories. Each runs as a Specific scan only after an admin approves it on the scan page | admin |

**Engines.** Both engines follow one interface (`engines/base.py`: start, progress, stop, results).
- `engines/zap_engine.py` drives the ZAP daemon.
- `engines/builtin_engine.py` runs TriageLens's own checks: security headers, cookie flags, CORS reflection, TLS, open redirect, directory listing, verbose errors and version banners.
- The built-in checks send **GET only** to the job's pinned address and never follow redirects. Each job is capped at 60 requests.
- The only values the checks add are an `Origin: https://cors-check.invalid` header and the URL `https://redirect-check.invalid/…`. These use the reserved `.invalid` domain, which never resolves.

**Unified findings.** Every finding is stored in `scans.db` (`scan_findings`) and in `data/scans/scan-N.findings.json`. Each record has these fields:
- name and category;
- URL and parameter;
- severity and confidence;
- evidence: a request and response excerpt with cookie, authorisation and token values **redacted**;
- the detection method (`zap:<rule>` or `builtin:<check>`);
- remediation;
- CWE, OWASP Top 10, WSTG and CVE (from ZAP's text);
- the mode.

The ZAP report file is still saved for the `import-zap` command. None of this goes into the study register, and the study's `Finding` schema is unchanged.

**Safety settings on every ZAP job.**
- A fresh session.
- Two threads.
- A context limited to the target origin, minus logout, setup, security, reset and delete pages.
- A spider that does not submit POST forms.

**Rule IDs.** These were checked against ZAP 2.17.0 (`tests/fixtures/zap-2.17.0-rules.json`). Three IDs need add-ons the zap-stable image lacks: 40046 (SSRF), 10063 and 10094. The runner logs any missing ID and skips it. A Specific scan whose rules all are missing, and which has no built-in check, fails with a clear message.

**AI-Assisted.**
- The model sees only finding names, categories and URL paths, never request or response bodies.
- It uses its own prompt, `advisor-1.0`; the frozen v1.0 prompt is not used.
- Proposals are labelled "AI suggestion, not verified".
- If the model server cannot be reached, the Quick results stand and the log says so.

**DVWA lab.** `make dvwa-up` starts DVWA with login switched off and security level "low". It runs on its own internal network, behind 127.0.0.1:4280. Add `127.0.0.1:4280` to `TRIAGE_LAB_ALLOWLIST` (already set in `kali.env`).

## Uploaded reports (Module 4 upload page)

The **Uploaded reports** page lets signed-in users upload a ZAP JSON report,
a ZAP XML report, a Burp scan-issues XML export or Burp saved items. Users can
read and delete their own uploads; administrators can see all uploads.
Comparisons are limited to reports visible to the signed-in user. Each import is recorded with its engine (`zap-import` or `burp-import`) and is read into the same unified format as live scans, so the Compare page can pair any scan with any import. ZAP's traditional-json-plus report carries the request and response for each instance. Cookie and token values are redacted in the unified view.

- The format is detected from the content, not the file name.
- Limits: 20 MB, 5,000 findings. XML with an ENTITY declaration or an external DTD is refused. Burp's own internal DOCTYPE is accepted. Other pages still accept bodies of 64 KB at most.
- The original file is stored by SHA-256 (owner-only permissions) in `data/uploads/`; the upload, who sent it and the hash go to the audit log, as does every refusal.
- Uploads live in `data/uploads.db`. They never change the study register, its
  working set or the frozen labels. Do not import uploaded reports into this
  frozen study.
- The Burp scan-issues reader follows the documented issue layout (name, host, path, location, severity, confidence, detail, CWE link, base64 request and response). It was tested on a hand-written sample, not on a real Burp Professional export; try your own file and report any field it misses.

## Five-level classification and executive summary (Module 5)

The **Triage summary** page shows every finding at one of five levels: Confirmed, Likely, Potential, False Positive, Needs Manual Verification. You choose the AI condition (B, C or D).

- Three layers are shown side by side: scanner (risk, confidence), AI interpretation (the model's level and mean confidence) and manual verification (the frozen label).
- **Confirmed** comes only from a manual "genuine" label. The model cannot produce it, whatever it says. A manual "false positive" label sets False Positive and notes any disagreement with the AI.
- The AI level comes from plain code (`rag.classify`): strong, cited, checked genuine calls are Likely; weak or unchecked ones are Potential; "uncertain", invalid answers and unsupported false-positive calls need manual verification. Certainty words in an explanation are flagged and ignored.
- Several repeats are combined by the most common level; a tie goes to Needs Manual Verification. Findings the chosen condition never analysed show as "Not analysed".
- The executive summary is generated by code from the counts. It lists counts, how many levels came from people, how many need manual verification and the top findings to review. It does not claim accuracy; that stays on the Triage accuracy and Detection accuracy pages.
- On a finding detail page, an administrator can run Condition D for that one frozen finding using the configured local model. The action stores its analysis in the separate knowledge database, never in the study register. Full-set reruns remain available through `triage rag-analyse --model MODEL`.
- Condition D now uses prompt **v2.0** (`analysis.py`, frozen; its hash is in `tests/test_module5.py`). The model fills fixed fields: condition_present (yes/no/unknown with evidence IDs and quotes), resource_sensitivity, exploitability_evidence, missing_evidence, verdict, explanation, validation_step, remediation. The stored rag-1.0 answers are still read with the old rules.
- D is in the downloads (Markdown, CSV, HTML), like B and C.

### Plan rules for the classes (Module 5)

- **Likely**: the model says genuine, condition_present is yes, at least one quote, every quote and ID passes the checker, and missing_evidence is empty.
- **Potential**: genuine, but evidence is missing, a quote fails, there is no quote, or the condition is not shown.
- **False Positive**: the model says false positive with condition_present no and a checked quote; or a verifier shows the condition absent; or a person says so.
- **Needs Manual Verification**: invalid or uncertain answers, contradictions (genuine with condition "no", false positive with "yes"), unsupported false-positive calls, tied repeats, and every assisted-manual category (session management, access control, authentication).
- **Confirmed**: only a deterministic verifier or a person. `tests/test_module5.py` proves no code path writes Confirmed from model output alone (exhaustive over the fields, a CHECK constraint on the AI table, and a source scan for the word).

### AI analysis of scan findings

On a finished scan's page, the owner (or an admin) can **Analyse up to 25 findings** (one per rule, highest severity first). One analysis runs at a time; the page refreshes until it is done. Each finding's page shows three layers:

- grey **scanner evidence** (what the tool reported);
- blue **AI interpretation**, labelled "AI, not verified", with the fields, quotes, checker result and why it got its class;
- green **verification**: **Run verifier** (where one exists: missing CSP, X-Content-Type-Options, anti-framing, Referrer-Policy, HSTS, version banners; one GET to the lab and a test in code) and **I verified it: genuine / false positive** (a note of what was checked is required). Each entry shows who and when.

Hints point out possible duplicates (same rule and endpoint), a parameter reported on several endpoints, and a rule reported site-wide. They never merge findings or change a class. The scan page has an **executive summary** written by code from the counts, and a **technical report** in Markdown, HTML or JSON. The citation checker runs again on every AI answer the report includes.

## Detection accuracy against ground truth (Module 6)

- **Page.** `/evaluation`. Signed-in users can read it, and only administrators see the run button. The
  page shows stored, finished runs only. Every metric is recomputed from the raw outcomes in
  `data/evaluation.db`, and a zero denominator shows "n/a" with its reason.
- **Ground truth.** `data/groundtruth/owasp-benchmark-1.2/benchmark-1.2-s200.csv` holds 200 cases chosen from
  OWASP's own expected results (sha256 `fc7540a0…`). It is frozen with `triage gt-freeze`, after which the
  tables refuse UPDATE and DELETE.
- **Lab.** `make bench-up` starts the OWASP Benchmark offline on its own internal network, behind
  `https://127.0.0.1:8443/`. `kali.env` adds that address to the allowlist.
- **Run.** `triage eval-detect --spec benchmark-1.2-s200-v1`, or the admin button. It runs only specs in
  `evalv2/prereg.py`, and only when the file, the database and the spec hold the same hash. Steps:
  1. One normal request per case goes through ZAP, built as the Benchmark crawler builds it.
  2. ZAP's default active scan runs, with cookie and header injection added. ZAP's options are restored
     afterwards.
  3. Built-in GET checks run on the case URLs.
  4. Every alert is read back.
  5. The AI (rag-2.0) judges each distinct (category, endpoint, parameter) once.
  6. The results are scored as three systems.
- **Rules.** The matching rules and the "framework with AI" rule are in `docs/preregistration_detection.md`
  and `evalv2/match.py`. The hash of match.py is stored with every run.
- **Not built.** DVWA ground truth (it needs labels written and reproduced by a person) and the Burp row (no
  scanner in Burp Community).

## Ownership, edit user and downloads (Modules 7 to 9)

- **Ownership.** Uploads and scan history belong to the user who made them. A user sees and opens only their own; another person's upload or scan looks like it does not exist (404). Administrators see everything. Comparing uploads is limited to what you can see. Users can upload reports (parse-only, 20 MB, 50 per user, audited) and delete their own uploads. Users can start passive scans of their own approved targets and stop their own scans; active and module scans are admin-only, because they send attack traffic.
- **Edit user.** Administrators open Users, then Edit, to rename a user or change their role. You cannot change your own role, remove the last active admin, or reuse a name. A role change ends that user's sessions. A rename moves their uploads and scan history. Every change is audited.
- **Downloads.** The Triage summary page offers the executive summary as Markdown and the findings table as CSV (conditions B and C). Each upload page offers its findings as CSV. CSV cells that start with =, +, - or @ are prefixed so spreadsheets do not run them as formulas. Downloads are audited.

## Gap closure: related findings, history, migrations, charts, HTML report

- **Related findings.** Each finding page lists up to five findings in the same category that share its endpoint, CWE or parameter, with the reason. It is a lookup aid, not proof that two findings are the same issue.
- **Scan history.** The table now shows duration and can be filtered by state, target text and (for admins) user. Module 9 extended this; see below.
- **Migrations.** (Superseded by Module 10: numbered SQL files and a `schema_version` table; see below.) The scans, uploads and knowledge databases keep a version number (`PRAGMA user_version`). `triage.migrate` applies pending steps in order, each in a transaction, and refuses a database newer than the program. Databases made by an earlier build upgrade on first open. Add a new step at the end of the `MIGRATIONS` list in the module when a schema changes; never edit an old one.
- **Charts.** Upload and scan pages draw findings by scanner risk as an inline SVG bar chart.
- **HTML report.** The Triage summary page also downloads a self-contained HTML report (all values escaped, no script). Use your browser's Print, then Save as PDF. The dashboard does not generate PDF files itself.
- **Second target (DVWA).** Scans accept only allowlisted or authorised-scope targets. To scan a local DVWA, add its address, for example `export TRIAGE_LAB_ALLOWLIST="127.0.0.1:3000,127.0.0.1:8081"`, then restart the dashboard. Any accuracy claim about DVWA needs its own hand-verified labels from a real run.

## Scan history search and filters (Module 9)

- The History table on **Scans** has a search box (scan number such as `#12`, target, scan type, user or error text) and filters for date range (by the day the scan was created, UTC; both ends included), state, "has severity" (at least one finding of that level; old "Informational" findings count as Info), engine (ZAP or built-in checks), target text and, for admins, user. Results come 25 to a page, newest first; the page links keep the filters.
- All filtering and paging run in SQL on the server (`src/triage/scanhistory.py`), with bound parameters. A user's own name is always part of the query, so no filter can show another user's scan; a `user=` value from a non-admin is ignored and the page says so. Invalid values (unknown state, bad date, a reversed range) are dropped and named on the page.
- Each scan page now lists its configuration and timings (profile, target and the addresses it was pinned to, created, started, finished) and, when an earlier scan of the same target with a result exists, a link **Compare with the previous scan of this target**. A user only gets their own earlier scans; an admin gets the latest scan of that target by anyone. The link opens the normal comparison page.
- Imports (zap-import, burp-import) stay on Uploaded reports; this history lists dashboard scans.

## Engineering rules (Module 10)

- **Migrations** are plain numbered SQL files in `src/triage/migrations/<database>/` (`0001_base_schema.sql`, ...). Each database records applied files in `schema_version` with the file's sha256. Never edit an applied file: add the next number. `triage db-versions` shows what each database has.
- **Input validation.** Every form field, query argument and upload goes through one pydantic model in `src/triage/web/forms.py`. Text is cut to a length limit, unknown choices fall back to a default, and hard rules (a numeric target id, a password of at most 1,024 characters) give 400. No route reads the request directly.
- **Secrets** are in `~/.config/triagelens/secrets.env` (mode 600, outside the project): the Flask session key, the MFA encryption key, the ZAP API key and the DVWA lab DB password. MFA secrets are stored encrypted in `data/web_users.db`. The launcher creates the file on first start. Keep a private backup of it: losing it means every user enrols MFA again.
- **ZAP key** is sent in the `X-ZAP-API-Key` header, never in the URL (so it is not in ZAP's request log).
- **Logs.** `data/logs/triage.jsonl` gets one JSON line per audit event (sign-ins, scans started, stopped and refused, approvals, imports, exports, admin actions) and per finished scan job. Secrets are dropped or replaced by `[secret]`.

## Look and feel, health and setup (release, 2026-12-09)

- One stylesheet (`static/app.css`) built on colour tokens, and one logo (`static/logo.svg`, also the favicon).
  Still no JavaScript and no inline styles, so the CSP stays `default-src 'none'; style-src 'self'; img-src 'self' data:`.
- **Themes:** light and dark. The choice (sidebar buttons on every page, or Account → Appearance: System, Light, Dark) is a cookie `triage_theme`,
  validated in `forms.py` (anything else means System), HttpOnly and SameSite=Strict, set only by a CSRF-protected POST.
- **Colours with meaning:** severities and the five classes have fixed colours used by dots, tiles, badges and
  charts alike, in both themes.
- **Getting started** checklist on Home until the first decision; **How it works** rewritten in plain language
  (what can be scanned, scan types, the five classes), with the developer tables below it.
- **System health** (`/admin/health`, admins): the `triage doctor` checks with fixes.
- **Free-memory guard:** an attacking scan needs `min_free_mb` (Scan settings, default 1024 MB) free; Quick
  needs half. The AJAX spider opens one browser.
- **Host names:** the dashboard answers only to `127.0.0.1` and `localhost` (`TRIAGE_ALLOWED_HOSTS` adds more).
- Accessibility and layout: skip link, visible focus rings, status messages announced, `prefers-reduced-motion`,
  phone layout without sideways scrolling, print styles.
- Checked as headless Chromium screenshots of Home, How it works, Scans, Detection accuracy, System health,
  Account and sign-in, in light and dark and at phone width; not in every browser.

## Interface rules (redesign, 2026-12-14)

- No JavaScript. Tabs, severity filters, the scan form's conditional fields and the mobile menu are radio buttons,
  checkboxes and `<details>` styled with CSS (`:checked`, `:has()`), so they work with the keyboard and under the
  strict Content-Security-Policy. `:has()` needs Firefox 121, Chrome 105, Safari 15.4 or later.
- Shared pieces (icons, severity badges, states, donut, empty states) are macros in `templates/_ui.html`.
- The font (Inter) is served by the dashboard itself; nothing loads from another site.
- Pages are never cached (`no-store`). Only the style sheet, font and logo are, under a content-hash address.
- People see scan names ("OWASP Top 10 2025"), not internal keys (`standard:owasp_top10_2025`).
