# TriageLens security review

*Review carried out on 2026-12-09 by Claude Code (AI assistant) at the student's request. It is a structured
self-review of the project's own code and configuration, not an independent penetration test. Everything
marked "fixed" was changed in the code and is covered by a test that fails if the fix is removed.*

## 1. Scope and method

**In scope:** the Python package `src/triage/` (dashboard, scanning, uploads, AI pipeline, evaluation), the lab
configuration in `lab/`, the launcher scripts, the secrets handling, and the files that will be pushed to a
public GitHub repository.

**Out of scope:** the lab applications themselves (OWASP Juice Shop, DVWA, OWASP Benchmark are deliberately
vulnerable), the Windows model server host, and the Kali operating system.

**Method:**

| Step | Tool or approach | Result |
|---|---|---|
| Threat model | Assets, entry points and trust boundaries (section 2) | 7 entry points reviewed |
| Manual code review | Authentication, sessions, CSRF, CSP, ownership, scan guard, uploads, AI pipeline, secrets, logging, SQL building, template escaping | Findings SR-01 to SR-05 (round 1) |
| Second round (same day) | Host header and DNS rebinding against the dashboard itself, response headers, sign-in timing, availability of the lab VM during scans (a real Full scan that froze the VM), ZAP options read from the live daemon | Findings SR-06 to SR-10 (section 3a) |
| Static analysis | Bandit 1.9.4 over `src/` | 45 flags; 0 exploitable after triage (section 5) |
| Dependency audit | pip-audit 2.10.1 (PyPI advisory database) | 2 vulnerable packages; fixed (SR-03); now "No known vulnerabilities found" |
| Secret scan | Every file Git would commit, compared with the real secret values (values never printed) and common key formats | 0 hits; `scripts/check_before_push.sh` repeats this before each push |
| Network exposure | `docker ps` port bindings, Flask bind address, ZAP API address | Everything on 127.0.0.1 only |
| Live checks | Real ZAP 2.17.0 daemon; dashboard built from the real secrets file on copies of the databases | Header key accepted, wrong key refused; sign-in, pages and audit log work |
| Regression tests | `pytest` (383 tests); mutation checks on security fixes | All pass; removing a fix makes its test fail |
| Third round (2026-12-13) | Manual review of the VAPT additions (authorised scope, scan logins, schedules, standards, PDF/CSV reports, technology detection) and of the new routes' guards; live scans on DVWA and Juice Shop; Bandit and pip-audit again over all of `src/` | Findings SR-13 to SR-17 (section 3b); Bandit 44 flags, 0 high, 0 exploitable; pip-audit: no known vulnerabilities; 410 tests pass |
| Fourth round (2026-12-14) | Review of the interface redesign (new routes, forms, caching, CSP) and of the crawler changes; live Quick scans of `php.testinvicti.com`, a public test site; Bandit and pip-audit over all of `src/` | Finding SR-18 (section 3c); Bandit 45 flags, 0 high, 0 exploitable; pip-audit: no known vulnerabilities; 424 tests pass |

## 2. Threat model

**Assets:** the frozen research data (register, 50 labels, prompt v1.0, results), user accounts and MFA secrets,
the secrets file (session key, MFA encryption key, ZAP API key, DVWA lab password), scanner evidence (may hold
lab session tokens), and the integrity of results shown to an examiner.

**Trust boundaries and entry points:**

1. The browser to the dashboard (`127.0.0.1:8000`): sign-in, MFA, every form, query string and upload.
2. Uploaded scanner reports (untrusted XML and JSON).
3. Scan targets typed or requested by users: a server-side request forgery (SSRF) risk, because the server sends traffic to them.
4. Scanner evidence passed to the local model: prompt injection from attacker-controlled page content.
5. The model server on the Windows host (host-only network).
6. The ZAP API on loopback.
7. The public Git repository (accidental publication of secrets or personal data).

**Attackers considered:** a signed-in user trying to see or change another user's data or to scan outside the
lab; an anonymous local web page attempting cross-site requests; a malicious report file; a malicious target
page whose content tries to steer the AI; and accidental leakage by the owner (commits, logs).

## 3. Findings fixed in this review

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-01 | Medium | **XML upload guard could be bypassed by padding.** `parsers/upload.py` refused `<!ENTITY` and external DTDs only in the first 200 KB. A 300 KB comment before the DOCTYPE moved the declaration past the check. Impact was limited (Python's parser does not fetch external entities and expat 2.8.3 caps entity expansion), but the stated control did not hold. | Before parsing, the whole file is run through expat with handlers that refuse any entity declaration, unparsed entity, external entity reference or external DTD, wherever it appears. Burp's harmless internal DTD is still accepted. | `test_module10.py::test_entity_declaration_after_a_long_comment_is_still_refused` |
| SR-02 | Medium | **ZAP API key sent in the URL query string** (`zapapi.py`). Keys in URLs end up in proxy logs, error messages and history. | The key is sent in ZAP's `X-ZAP-API-Key` header. Verified against the real ZAP 2.17.0: accepted with the right key, refused with a wrong one. | `test_scans.py::test_zap_client_against_a_fake_http_server` (key in the header, never in a URL) |
| SR-03 | Medium | **Vulnerable dependencies:** `cryptography` 49.0.0 (PYSEC-2026-3552) and `pip` 26.1.2 (PYSEC-2026-3721). | Upgraded to `cryptography` 51.0.1 and pip 26.2; `pyproject.toml` now requires `cryptography>=50,<52`. pip-audit: no known vulnerabilities. | `pip-audit` (re-run before release) |
| SR-04 | Medium | **Secrets inside the project folder and MFA secrets in clear** (found while building Module 10). `data/web_secret.key` and the ZAP and DVWA keys in `kali.env` sat next to code that is pushed to GitHub. TOTP secrets were plain text in `data/web_users.db`. | All secrets moved to `~/.config/triagelens/secrets.env` (mode 0600, refused if readable by others or inside the project). MFA secrets are encrypted with Fernet (AES-128-CBC with HMAC-SHA256). `kali.env` holds no secrets. | `test_module10.py` (secrets file rules, encrypted MFA at rest, dashboard refuses to start without a session key) |
| SR-05 | Low | **Comparison download not audited**, unlike every other export. | Audited as `download` and written to the structured log. | `test_module10.py::test_audited_actions_reach_the_log_and_no_secret_leaks` |

During this work a command printed the DVWA **lab** database password into the AI session's output (a grep
pattern missed the variable's real name). It is a password for a local, deliberately vulnerable lab
database and went nowhere else. It is recorded in `docs/project_log.md`; rotating it is optional
(edit the secrets file, then `make dvwa-down` and `make dvwa-up`, which resets the DVWA lab database).

## 3a. Findings fixed in the second round

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-06 | Low | **The dashboard answered to any Host header.** A hostile web page opened in the tester's browser could point its own domain at 127.0.0.1 (DNS rebinding) and send requests to the dashboard. SameSite=Strict cookies kept it unauthenticated, but it could read the sign-in page and run failed sign-ins to lock accounts. | Flask `TRUSTED_HOSTS`: only `127.0.0.1` and `localhost` (plus names in `TRIAGE_ALLOWED_HOSTS`). Any other Host gets a plain-text 400 that builds no links from the header. Checked live. | `test_release2.py::test_dashboard_answers_only_to_local_host_names` |
| SR-07 | Info | **Missing cross-origin isolation headers.** | `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` on every response. | `test_release2.py::test_isolation_headers` |
| SR-08 | Low | **Sign-in timing revealed account state.** Unknown users already cost a dummy scrypt hash, but locked and disabled accounts answered at once, so timing told an attacker the name exists. | The same dummy hash is computed for locked and disabled accounts. | `test_release2.py::test_locked_and_disabled_accounts_cost_a_password_hash` |
| SR-09 | Medium (availability) | **A Full scan froze the lab VM.** Scan #1 (Full, Juice Shop) failed with a ZAP status time-out during the AJAX spider. ZAP's live setting showed `NumberOfBrowsers = 8`: ZAP's default of one headless Firefox per CPU core on an 8-core, 7.7 GB VM. One missed status reply also failed the whole job. | The client sets the AJAX spider to one browser (`zapapi.AJAX_BROWSERS`), and status polls are retried up to three times before a scan fails. Live re-check on Juice Shop: ZAP container peaked at about 1.9 GB with 2.8 GB still free. | `test_release2.py::test_ajax_spider_opens_one_browser_and_status_survives_a_missed_reply` |
| SR-10 | Low (availability) | **No resource check before heavy scans.** | Free-memory guard: an attacking scan needs `min_free_mb` (default 1024 MB, admin setting 0 to 8192) free; Quick needs half. Unknown memory never blocks. The launcher and `triage doctor` warn when memory is low. | `test_release2.py::test_attacking_scans_need_free_memory` and two more |
| SR-11 | Low | **Open redirect risk in the new theme switch.** The sidebar switch returns to the page it was used on, so it takes a `next` value. | `next` is accepted only as a local path (starts with `/`, not `//`, no backslash, no scheme); anything else goes to the Account page. CSRF token required. | `test_release2.py::test_sidebar_theme_switch_returns_to_the_page_and_never_off_site` |
| SR-12 | Medium (AI safety) | **No signal when scanner evidence tries to steer the AI** (OWASP LLM01). The target writes the evidence, so it can address the model directly. The frozen prompt cannot be changed. | `injection.py` checks request, response and matched text for 7 fixed pattern families (ignore-instructions, role change, system-prompt talk, chat control tokens, fake chat turns, classification orders, addressing the AI). A hit puts a warning on the finding page, a tag in the scan list, and a field in the JSON and SARIF reports. It never changes the class or the prompt. | `test_release3.py` (9 attack strings caught, 5 ordinary responses not flagged, end to end on the page and reports) |

Also fixed while reviewing usability: a target typed without a scheme (`127.0.0.1:3000`) now gets `http://`
(`https://` for ports 443 and 8443) before the usual checks. The allowlist and address checks are unchanged, and
`make zap-down` and the other stop targets now work without secrets loaded.

## 3b. Findings fixed in the third round (2026-12-13)

*Written by Claude Code (AI assistant). Scope: the features added on 2026-12-13, plus a fresh tool run over the
whole package.*

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-LIVE | High (found and fixed while building) | **A scan login's password reached the saved findings.** Live on DVWA, ZAP attached the login request (`username=admin&password=...`) to an alert as evidence, and it was written to `scan-N.findings.json`. | The secret (plain, URL-encoded, JSON-escaped) is removed from every findings field and from the saved ZAP report before anything is written. | `test_vapt_features.py::test_login_secret_never_reaches_findings_or_report_files` |
| SR-13 | Medium | **Login state could stay inside ZAP after a crash.** A session-header login is a ZAP replacer rule holding the token in clear, and forced-user mode is a global switch. Both were removed after the job, but not if the dashboard died mid-scan; a new ZAP session clears neither. The next scan would then have carried the old token. | Before each job, the engine removes every `triagelens-*` replacer rule and switches forced-user mode off, and logs that it did. | `test_sr13_stale_login_state_is_removed_from_zap_before_a_job` |
| SR-14 | Medium | **Repeat scans outlived their owner's rights.** A schedule kept starting scans after its owner was disabled, deleted or demoted from admin (who may then run Quick scans only). | Every run asks the users database first; a refusal pauses the schedule with the reason and writes an audit entry. | `test_sr14_schedule_pauses_when_the_owner_may_no_longer_scan`, `test_sr14_web_scheduler_checks_account_state` |
| SR-15 | Low | **Redaction gaps.** Secrets shorter than 3 characters were never redacted, and an HTTP Basic login appears in evidence base64-encoded, which plain text matching missed. | The password field's value is redacted by name (`pw=…`, `"pw": "…"`) whatever its length; very short secrets are redacted as whole words; the base64 `user:password` form is redacted too. | `test_sr15_redaction_covers_short_secrets_fields_and_basic_auth` |
| SR-16 | Low (availability) | **Regex backtracking in technology detection.** Three `<meta … generator …>` patterns used unbounded `[^>]+` twice; a hostile page took about 2 s per pattern per response, so a target could stall a scan by minutes. | Quantifiers bounded to 200 characters (0.0 s on the same input). | `test_sr16_technology_patterns_stay_fast_on_hostile_markup` |
| SR-17 | Low (information disclosure) | **Internal addresses shown to every user.** The Scans page listed the authorised scope (internal IPs added by admins) to non-admin users. | Shown to administrators only; users still see the lab allowlist. | `test_sr17_scope_addresses_are_shown_to_admins_only` |

Confirmed in place for the new features: the authorised scope needs a written authorisation, a confirmation tick
and an admin, is audited, refuses metadata, multicast and reserved addresses always and public ones unless
marked; every job re-checks scope and pins DNS. New id routes (`/scans/<id>/compliance`, `/schedules/<id>`)
call `require_owner_or_admin`; scope routes are admin-only; retest loads both scans through the ownership
check. Login URLs must be on the target origin; a header rule matches only the target origin. The secret is
Fernet-encrypted (HKDF from `TRIAGE_TOTP_KEY`), deleted when the job ends and at restart, and never rendered,
logged or audited. PDFs escape `( ) \` in every string; CSV downloads use the formula guard; filenames in
downloads are built from numbers and checked standard keys only.

## 3c. Fourth round: interface redesign and public sites (2026-12-14)

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-18 | Medium (correctness of scope rules) | **Scan rules did not recognise a site on its default port.** Origins are stored as `http://host:80/`, but ZAP and pages write `http://host/`. The context regex therefore put every link of a site on port 80 or 443 out of scope (a scan of 1 page that looked clean), and the login-header rule and the excluded-path rules used the same one spelling, so they would not have matched either. Found by a live scan; the lab uses other ports, so it never showed there. | One function, `scanguard.origin_regex`, builds every such rule and accepts both spellings and nothing else (not another port, scheme or host). Same site afterwards: 23 pages instead of 1. | `test_default_port_is_the_same_site_in_every_scan_rule` |

Also checked in this round:

- **Thin coverage is now visible.** A scan records how many addresses it found and warns when there were 3 or fewer.
- **Script redirects.** The crawler follows a first page that only redirects, at most 3 times, only inside the target,
  never to an excluded path, after a new DNS check. The patterns are bounded (no slow regex on hostile pages).
- **Refused scans** return to the form with the target and scan type in the address. The login never is, and a target
  that contains `@` (it may hold a password) is dropped.
- **CSP** gained only `font-src 'self'`. There is still no script and no inline style; a test checks nine pages.
- **Caching:** only `/static` files requested with a content hash may be cached; every page stays `no-store`.
- **SR-17 extended:** the New scan and Targets pages show the authorised scope to administrators only. The Targets page
  had still listed those addresses to every user until this round.
- **Practice sites** are a list, not a permission: adding one is admin-only, needs the confirmation tick and is audited.

## 4. Controls confirmed in place

| Area | Control | Where | Evidence |
|---|---|---|---|
| Passwords | scrypt hashes; at least 12 characters; not the username | `web/auth.py` | `test_web.py` |
| Brute force | 5 failures lock the account for 15 minutes (password and MFA) | `web/auth.py` | `test_web.py` |
| MFA | TOTP required for every account; a code cannot be replayed; secret encrypted at rest | `web/auth.py` | `test_web.py`, `test_module10.py` |
| Sessions | HttpOnly, SameSite=Strict cookie; cleared at sign-in (no fixation); 30-minute idle and 8-hour absolute limits; ended when password, MFA, role or active flag change | `web/__init__.py` | `test_web.py`; `test_module10.py::test_idle_and_absolute_session_limits_end_the_session` |
| CSRF | Token on every POST, compared in constant time | `web/__init__.py` | `test_web.py` |
| Browser hardening | CSP `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`; no JavaScript and no inline styles; nosniff, DENY framing, no-referrer, no-store, restrictive Permissions-Policy | `web/__init__.py` | `test_web.py`, `test_module8.py` (no `style=`) |
| Output escaping | Jinja autoescaping. The two `Markup` uses are the Markdown renderer (raw HTML disabled, only http(s), `#` and `/` links kept, renders local results files only) and the QR code SVG from the `qrcode` library | `web/__init__.py` | Manual review |
| Input validation | One pydantic layer for every form, query and upload; a source test fails if a route reads `request.*` | `web/forms.py` | `test_module10.py` |
| Host header | Only `127.0.0.1` and `localhost` (SR-06); cross-origin isolation headers (SR-07) | `web/__init__.py` | `test_release2.py` |
| Theme cookie | Read through the forms layer: only `system`, `light` or `dark`, anything else means `system`; HttpOnly, SameSite=Strict; set only by a CSRF-protected POST | `web/forms.py` | `test_release2.py::test_theme_choice_is_validated_and_needs_csrf` |
| Authorisation | `require_owner_or_admin` on every route that loads a record by id (404 for others); admin routes give 403 and are audited | `web/__init__.py` | `test_module7.py` (routes enumerated from the app) |
| Scan scope (SSRF) | Allowlist; loopback or private addresses only; cloud metadata and public IPs refused; address set pinned for the whole job and re-checked between phases (DNS rebinding) | `safety.py`, `scanguard.py` | `test_scans.py` |
| Scan abuse | One running scan; hourly and daily quotas; cool-down; time limits; users may run passive Quick scans only | `scans.py` | `test_scans.py` |
| Uploads | 20 MB and 5,000-finding caps; content-sniffed format; entity and external-DTD refusal; 50 uploads per user; parse-only (never executed or imported into the study) | `parsers/upload.py`, `uploads.py` | `test_uploads.py`, `test_module10.py` |
| Exports | CSV cells starting with `= + - @`, tab or CR are prefixed (no spreadsheet formula injection) | `export.py` | `test_ownership.py::test_csv_formula_injection_guard` |
| SQL | Every value is a bound parameter; only column names fixed in code are joined into SQL | all modules | Manual review of the 10 Bandit B608 flags |
| AI output | The model can never set "Confirmed"; classes are decided by code; citations and quotes are checked against the evidence | `levels.py`, `analysis.py`, `checker.py` | `test_module5.py` |
| Model privacy | The model server must be loopback or a listed host-only address; evidence never goes to an external service | `safety.py`, `llm.py` | `test_safety.py` |
| Frozen data | The register is opened read-only; ground-truth tables refuse UPDATE and DELETE (triggers); hashes recorded | `web/data.py`, `evalv2/store.py` | `test_web.py`, `test_module6.py` |
| Secrets and logs | Secrets file 0600 outside the project; no secret in the audit table or `data/logs/triage.jsonl` (secret-named fields dropped, values redacted) | `secretstore.py`, `logs.py` | `test_module10.py` |
| Network | Dashboard, ZAP API and every lab port bound to 127.0.0.1; the Benchmark container has no internet (internal network) | `lab/docker-compose.yml`, `web/__main__.py` | `docker ps` on 2026-12-09 |
| Migrations | Numbered SQL files with sha256 in `schema_version`; a changed or gapped file is refused | `migrate.py` | `test_module10.py` |

## 5. Static-analysis flags reviewed and not exploitable

| Bandit check | Count | Decision |
|---|---|---|
| B608 SQL built from strings | 11 | Only fixed column names (from code) are joined; all values are `?` parameters. Not exploitable. |
| B314/B405 XML parsing | 8 | Upload path now has the full-document expat guard (SR-01). The other parsers read pinned, hash-checked source files (CWE, CAPEC, Benchmark) or the researcher's own Burp export via the CLI. |
| B310 `urlopen` scheme | 6 | URLs come from code or are validated first: ZAP must be loopback, the model URL must pass the local-only check, knowledge sources are pinned https URLs. |
| B324 SHA-1 | 3 | Used to build stable finding IDs, not for security. Now marked `usedforsecurity=False` (same digests, so the frozen study's IDs are unchanged); Bandit no longer reports any high-severity issue, and CI fails if one appears. |
| B323 unverified TLS context | 2 | The built-in checks talk only to pinned lab addresses, whose certificates are self-signed (Benchmark). Needed to test the lab; never used for other hosts. |
| B311 `random` | 5 | Seeded sampling for reproducible statistics and subsets, not secrets. |
| B704 `Markup` | 2 | See "Output escaping" above. |
| B110 `try/except/pass` | 5 | Logging and best-effort cleanup that must not break a request or a run. |
| B404/B603/B607 subprocess (second round) | 3 | `doctor.py` runs the fixed command `docker info` with no shell, no user input and a timeout, to report whether Docker is running. |

## 6. Residual risks (accepted, with reasons)

| ID | Risk | Why accepted | What to do if the setting changes |
|---|---|---|---|
| R-01 | The ZAP API key is on the ZAP container's command line, so local users can see it with `ps` or `docker inspect`. | Single-user Kali VM; ZAP listens on loopback only. | Use a ZAP config file mounted read-only, or a dedicated user. |
| R-02 | The dashboard runs on Flask's built-in server over plain HTTP, so the cookie has no `Secure` flag. | Bound to 127.0.0.1; nothing crosses a network. | Behind any network: run a production WSGI server (e.g. gunicorn) behind TLS and set `SESSION_COOKIE_SECURE=True`. |
| R-03 | Prompt injection: a hostile page could word its content to steer the AI towards "False Positive", and the "framework with AI" filter would then drop a real finding. | The AI never confirms; "Needs Manual Verification" stays reported; every AI class is shown as advisory; in the detection run the AI removed 0 findings. Since SR-12, evidence with instruction-like text is flagged to the reviewer (pattern based, so a reworded attack can get through). | Keep a person in the loop; never auto-close findings on the AI's class. |
| R-04 | Published study data includes lab session tokens (e.g. one Juice Shop JWT in `data/burp_manual.xml`). | Throwaway local lab accounts; Juice Shop's signing key is public anyway. | Do not reuse lab passwords anywhere else. |
| R-05 | If the secrets file is lost, MFA secrets cannot be decrypted. | Safe failure: users re-enrol MFA (admin Reset MFA). | Keep a private backup of `~/.config/triagelens/secrets.env` (mode 600, outside the repository). |
| R-06 | No rate limit on pages other than sign-in and scans. | Loopback-only, small number of trusted users. | Add a limiter if the dashboard is ever shared. |
| R-07 | One administrator can approve and run everything (no two-person rule). | Single-researcher project. | Add approvals by a second admin for active scans if needed. |
| R-08 | During a login scan, ZAP itself holds the credentials (in its context, and the login request in its session history inside the container). | ZAP is loopback-only in its own container; contexts and users are removed after the job and the next job starts a new session. | Restart the ZAP container after scanning a sensitive system; use a dedicated test account, never a real person's. |
| R-09 | A scan of an authorised-scope address is only as legitimate as the authorisation the admin recorded; the tool cannot verify it. | The record, the tick and the audit entry make the decision deliberate and traceable. | Keep the written permission (with its reference) outside the tool. |

## 7. Publishing to GitHub

- `.gitignore` excludes: secrets and keys, `kali.env`, the users, scans and uploads databases, logs, backups,
  caches and the `.docx`/`.pdf` documents (the UWE report stays private until it is assessed).
- Included on purpose (the owner chose a public repository with the study data): the frozen register,
  labels, results, scoring sheets, the evaluation database, the knowledge base and its raw sources (licences
  in `docs/KB_SOURCES.md`; OWASP Benchmark files under GPL-2.0 with their licence file), and the lab ZAP reports.
- `scripts/check_before_push.sh` must pass before every push: it fails on a forbidden file, on any value from
  the secrets file, on common credential formats and on files over 50 MB.

## 8. How to repeat this review

```bash
. .venv/bin/activate
python -m pytest -q                       # 424 tests
triage doctor                             # configuration, secrets file mode, frozen hashes, services
python -m pip install bandit pip-audit    # once
python -m bandit -q -r src                # triage the flags against section 5
python -m pip_audit                       # expect: No known vulnerabilities found
./scripts/check_before_push.sh            # before every push
docker ps --format '{{.Names}} {{.Ports}}'   # every port on 127.0.0.1
```
