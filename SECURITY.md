# Security

TriageLens holds scanner evidence (which can contain cookies, tokens and client paths) and can send attack
traffic on request. It is treated as an attack target itself. This file describes the rules, the controls
that enforce them in code, how each is tested, and what is not yet verified.

## Scope and authorised use

- **For authorised testing only.** Scans may target:
  - the local lab: OWASP Juice Shop at `127.0.0.1:3000`, plus any host:port in `TRIAGE_LAB_ALLOWLIST` (DVWA on
    4280 and the OWASP Benchmark on 8443 in `kali.env`);
  - the **authorised scope**: addresses an administrator added on the Targets page with a written record of who
    gave permission. A public address needs a separate confirmation.

  Everything else is refused. The research study used the lab only. Testing a system without its owner's
  permission may break the UK Computer Misuse Act 1990 and Nepal's Electronic Transactions Act 2063.
- **Public practice sites.** The Targets page lists the test sites Invicti publishes at http://testinvicti.com/.
  The list grants nothing: an administrator must still add and confirm a site. They are shared, so prefer Quick scans.
- **Local only.** The dashboard listens on `127.0.0.1`. The model server and the ZAP API must be local.
  Evidence is never sent to an external service.
- **No exploit payloads** are stored in the knowledge base or the code. Scan modules only choose among ZAP's
  built-in rules.

## Reporting a problem

This is a single-person university project with no public deployment. Report security issues privately to
the project owner, not in a public issue tracker. Include the file and line, a reproducible input, and the
effect.

## Controls

| Threat | Control (where) | Test |
|---|---|---|
| Scanning a host you do not own | Lab allowlist or authorised scope; target must resolve only to loopback or private addresses, unless the scope entry is marked public (`safety.py`, `scanguard.py`) | `tests/test_scans.py`, `tests/test_safety.py` |
| SSRF through the target field (cloud metadata, decimal or IPv6 forms, credentials in the URL) | Plain http(s) origin only; userinfo, query, fragment and odd characters refused; link-local, multicast and reserved addresses always refused, public ones unless authorised as public (`scanguard.normalise_target`, `check_addresses`) | `tests/test_scans.py` |
| DNS rebinding | Address set pinned at job creation and re-checked before each phase (`scanguard.recheck`) | resolver-mock test in `tests/test_scans.py` |
| Scan results from off-target hosts | Alerts filtered to the target origin before saving (`scanguard.in_scope`) | `tests/test_scans.py` |
| Scan rules missing, or reaching past, the target | Every pattern given to ZAP (context, exclusions, login header) comes from `scanguard.origin_regex`: the exact scheme, host and port, with a default port recognised whether or not it is written. A script redirect is followed at most 3 times, only inside the target and never to an excluded path (`engines/zap_engine.py`) | `tests/test_ui.py` |
| A thin scan read as "safe" | The scan page warns when the crawler found 3 addresses or fewer (`scans.FEW_PAGES`) | `tests/test_ui.py` |
| One user flooding scans | One running scan in total. Admin-editable limits on the Scan settings page, each held inside safe bounds (`scans.SETTINGS`): per-user hourly limit (default 5) and daily quota (20), cool-down (60 s), whole-scan time limit (3600 s) and per-phase limits, ZAP threads (2), active-scan delay per request, and free memory needed to start (1024 MB for attacking scans, half for Quick; `scans.check_memory`). The AJAX spider opens one browser, not one per CPU core (`zapapi.AJAX_BROWSERS`) | `tests/test_scans.py`, `tests/test_release2.py` |
| A user widening what may be scanned | Targets are requested on `/targets`. Lab origins are approved automatically; anything else stays pending and an admin **cannot** approve it while it is out of scope (off the allowlist and not in the authorised scope) (`scans.request_target`, `decide_target`). Every job still runs the full scan guard, approved target or not | `tests/test_scans.py` (targets tests) |
| An admin widening scope carelessly | Addresses beyond the allowlist go into the authorised scope only with a written authorisation and a confirmation tick, are audited, and must resolve to a private address unless the admin marks the entry as a public address with written permission. Metadata, multicast and reserved addresses are refused always. Revoking stops new scans and pauses schedules (`scans.add_scope`, `revoke_scope`, `scanguard.Scope`) | `tests/test_vapt_features.py` |
| Scan login secrets leaking | Password or session header encrypted at rest (Fernet, key derived by HKDF from TRIAGE_TOTP_KEY), decrypted only in the scan thread, deleted when the job ends (and at restart), never shown, logged or audited; redacted from findings evidence, the saved ZAP report and error text; login URL must be on the target origin; a header rule applies only to the target origin and is removed from ZAP after the job (`scanauth.py`) | `tests/test_vapt_features.py` |
| Who may scan | Admins: any URL on the allowlist or in the authorised scope, or an approved target, any profile. Users: **Quick only** (no attack requests), and only on their own approved targets; free-text URLs, every other profile (Full, chosen checks, standards, AI-Assisted), pending/rejected or other users' targets give 403 and an audit entry. Stop: admins any job, others only their own (404 otherwise) (`web/__init__.py` `scans_start`, `scan_stop`) | `tests/test_scans.py` |
| Results from one scan leaking into another | Each job starts a fresh ZAP session, so a report holds only that job's alerts (e.g. no active-scan alerts in a later passive report) (`scans.execute`, `zapapi.new_session`) | `tests/test_scans.py`; checked live 2026-12-08 |
| Built-in checks doing harm | GET only (POST refused in code), sent to the job's pinned address with the Host header set, no redirects followed, 256 KB read cap, 60 requests per job. The only values added are an `Origin` header and a URL in the reserved `.invalid` domain (`engines/builtin_engine.py`) | `tests/test_engines.py` (local HTTP server; fake fetch) |
| Crawlers changing lab state | ZAP context excludes logout, setup, security-level, reset and delete URLs; the spider does not submit POST forms (`engines/zap_engine.py`) | `tests/test_scans.py` |
| A category scan running more than it says | Specific and Custom scans use a temporary policy with only the category's active rules and only its passive rules; the rules used and the missing ones are written to the scan log; ZAP settings are restored even when set-up fails | `tests/test_scans.py`; live DVWA SQLi run (see `docs/project_log.md`) |
| Secrets stored in scan evidence | Cookie, Set-Cookie, Authorization and token header values are redacted before unified findings are saved (`scanfindings.redact_headers`) | `tests/test_engines.py`, `tests/test_scans.py` |
| Code in the category file | `categories.yaml` is read with `yaml.safe_load` and checked field by field (`scancats.parse`) | `tests/test_engines.py` |
| AI-Assisted scans acting on their own | The model sees finding names and paths only; its proposals are limited to known categories with active rules and stored as pending; each runs only after an admin approves it, through the same guard and limits (`scanadvisor.py`) | `tests/test_scans.py`, `tests/test_engines.py` |
| Dashboard reached by a hostile web page (DNS rebinding) | Flask `TRUSTED_HOSTS`: only the host names `127.0.0.1` and `localhost` (plus `TRIAGE_ALLOWED_HOSTS`); other names get a plain 400. Cross-origin opener and resource policies `same-origin` | `tests/test_release2.py`; live check 2026-12-09 |
| ZAP API exposed | Client refuses any non-loopback ZAP address; API key sent in the `X-ZAP-API-Key` header with each call, never in the URL (`zapapi.py`). The daemon (`make zap-up`) binds 127.0.0.1:8090 only and needs the key | `tests/test_scans.py` (fake ZAP); live check 2026-12-08: no reply without the key, refused on the LAN and Docker bridge addresses |
| Evidence leaving the machine | LLM and embedder addresses must be loopback or listed in `TRIAGE_LLM_HOSTONLY` (`safety.assert_local_llm`) | `tests/test_safety.py`, `tests/test_kb_rag.py` (embedder) |
| Password guessing | scrypt hashes, 12-character minimum, lockout after 5 failures for 15 min, dummy hash against user enumeration (`web/auth.py`) | `tests/test_web.py` |
| Stolen password | TOTP MFA required at first sign-in (`web/auth.py`) | `tests/test_web.py` |
| Session theft or fixation | HttpOnly, SameSite=Strict cookie; 30 min idle and 8 h absolute timeout; a fingerprint ends sessions after a password or role change (`web/__init__.py`) | `tests/test_web.py`, `tests/test_ownership.py` |
| CSRF | Token on every POST, compared in constant time (`web/__init__.py`) | `tests/test_web.py` |
| Reading another user's data | One helper, `require_owner_or_admin`, on every route that loads a record by id. Another user's record and a missing one both return 404, so ids cannot be probed. A comparison naming someone else's scan or import is a 404 too (`web/__init__.py`) | `tests/test_module7.py` (routes enumerated from the app; source check that every id route uses the helper), `tests/test_ownership.py` |
| Another user's scans through history search or filters | Filters and paging run in SQL with bound parameters, and the user's own name is always in the query; a `user=` value from a non-admin is ignored; LIKE wildcards are escaped; every value is validated and invalid ones are dropped (`scanhistory.py`) | `tests/test_module9.py` (320 filter combinations as each of two users, and through the page) |
| Malformed or oversized input | One validation layer, `web/forms.py` (pydantic): every form field, query argument and upload is read through a model; text is length-capped, choices fall back to a default, hard rules (numeric ids, password length) give 400. A source test fails if any route reads `request.form`, `request.args` or `request.files` itself | `tests/test_module10.py` |
| Unrecorded actions | Scans started, stopped and refused, targets and AI proposals approved or rejected, imports (uploads) and exports (every download, including comparisons) are audited, and every audit event is also a JSON line in `data/logs/triage.jsonl`; the scan runner logs each job's outcome | `tests/test_module10.py` |
| A user reaching admin functions | `admin_required` on every admin route; refusals are 403 and audited as `forbidden` | `tests/test_module7.py` tries every admin route as a user |
| Admin functions | `admin_required` on users, audit, Condition D runs on study findings, target approval, scan settings, AI proposals and every profile except Quick (AI analysis and verification of a scan's findings: the scan's owner or an admin) | `tests/test_web.py`, `tests/test_ownership.py` |
| Authorised addresses shown to other users | The scope list appears only to administrators, on the Targets and New scan pages | `tests/test_vapt_features.py` |
| Private pages left in a browser cache | Every page is `no-store`; only the style sheet, font and logo, requested with a content hash, may be cached | `tests/test_ui.py` |
| Stored XSS from scanner or model text | Jinja auto-escaping; evidence shown in `<pre>`; CSP `default-src 'none'` (style, images and font from the dashboard itself only), no JavaScript, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store` | `tests/test_web.py` (an `onerror` payload renders as text) |
| Malicious uploaded report (XML bomb, XXE, huge file) | 20 MB cap; ENTITY declarations and external DTDs refused anywhere in the document, checked by a full expat pass before parsing (padding cannot hide them); 5,000-finding cap; content sniffing; 64 KB body limit on every other POST (`parsers/upload.py`) | `tests/test_uploads.py`, `tests/test_module10.py` |
| Spreadsheet formula injection in downloads | Cells starting with `= + - @` (or a tab or CR) are prefixed with an apostrophe (`export.safe_cell`) | `tests/test_ownership.py` |
| Prompt injection inside HTTP evidence | Model has no tools; evidence is quoted data; classes are set by code from fixed fields (`analysis.classify`); extra keys in a reply are dropped; "Confirmed" only from a person or a deterministic verifier (`levels.decide`), and the AI table has a CHECK constraint that refuses it; evidence with instruction-like text is flagged to the reviewer (`injection.py`) | `tests/test_module5.py`, `tests/test_kb_rag.py`, `tests/test_levels.py`, `tests/test_release3.py` |
| A verifier reaching a host it should not | `verify.run` uses the scan guard (allowlist or authorised scope, private addresses, pinned DNS, origin scope), sends one GET with no redirects, and never runs for imported findings (`verify.py`) | `tests/test_module5.py` |
| False verification under someone else's name | Manual verifications store the signed-in user and the time; a note of what was checked is required; only the scan's owner or an admin can verify; every run is audited | `tests/test_module5.py` |
| Knowledge-base poisoning or contamination | Records need source, URL and licence; private or restricted records refused; payload-like text refused; lab-specific records tagged and excluded from Condition D; sources fetched only from pinned https addresses with a sha256 manifest; source XML with a DOCTYPE or ENTITY refused; snapshot frozen (`kb.py`, `kbsources/`) | `tests/test_kb_rag.py`, `tests/test_kbsources.py` |
| A detection run on unregistered or altered ground truth | Runs start only from a spec in `evalv2/prereg.py`. The ground-truth file, the database and the spec must hold the same sha256. `gt_sets`, `gt_items` and `eval_results` refuse UPDATE and DELETE (triggers). The run button is admin-only, CSRF-protected and audited (`eval_start`, `eval_refused`) | `tests/test_module6.py` |
| The Benchmark lab reaching out, or being reached | The Benchmark container runs offline on its own `internal` network, behind a TLS-passthrough gateway bound to 127.0.0.1:8443. The image is pinned by digest. It is scanned only through the scan guard (allowlist, pinned DNS); a non-lab origin fails before any request | `tests/test_module6.py`; `docker-compose.yml` |
| ZAP left in a changed state after an evaluation | Cookie and header injection options are read first and restored in `finally`, also after a failure | `tests/test_module6.py` |
| Changes to the frozen study | Register opened read-only by the dashboard; labels, prompt v1.0 and results hashed in `docs/project_log.md` | `tests/test_web.py`, hash check |

## Secrets

- Module 10: every secret lives in one file outside the project, `~/.config/triagelens/secrets.env` (or
  `$TRIAGE_SECRETS_FILE`), mode 0600: the Flask session key, the key that encrypts MFA secrets, the ZAP API key and
  the DVWA lab database password. `triage secrets-init` creates it (the launcher does this on first start) and
  keeps existing values. The program refuses the file if other users can read it or if it lies inside the
  project folder, and the dashboard will not start without a session key. `kali.env` holds no secrets; it sources
  this file. Back the file up privately: without `TRIAGE_TOTP_KEY` the stored MFA secrets cannot be read and
  every user must enrol MFA again (an admin uses Reset MFA).
- MFA (TOTP) secrets are stored encrypted in `data/web_users.db` (Fernet, prefix `fernet:`); a secret written in
  clear by an older build is encrypted the next time the database is opened.
- No secret is written to the audit table or the structured log (`data/logs/triage.jsonl`): fields named like
  secrets are dropped and known secret values are replaced by `[secret]` (`tests/test_module10.py`).
- Never commit `kali.env`, anything in `data/`, scan reports in `lab/reports/`, or Burp project files: they can
  contain session tokens.

## Detailed review

The full security review (threat model, fixes SR-01 to SR-18, Bandit triage, dependency audit,
residual risks and how to repeat it) is in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).
Before publishing the repository, run `./scripts/check_before_push.sh`.

## Not yet verified

- Full or other attack scans of a public site: only Quick scans were run, against `php.testinvicti.com`
  (2026-12-14). Full scans completed on DVWA and Juice Shop on 2026-12-13. On 2026-12-08 these ran live through the dashboard routes with
  scratch databases: Quick scans (start, stop, restart, viewer scan), Full and AI-Assisted on Juice Shop, and a
  Specific SQL injection scan on DVWA. The automated tests use a fake ZAP.
- The built-in TLS checks were run against one real HTTPS target, the OWASP Benchmark (self-signed certificate,
  reported as not trusted), during the Module 6 smoke and evaluation runs. No other HTTPS target was tried.
- A full port scan of the host. Only the ZAP API port was checked (no reply on the LAN or Docker bridge address).
- A real Burp Professional scan-issues export through the upload parser.
- Browser rendering of every page as admin and as an ordinary user (the main pages were checked as headless screenshots).
- The pattern-based payload screen is not a guarantee.
