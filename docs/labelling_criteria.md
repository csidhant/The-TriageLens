# Labelling criteria (proposal 8.1)

Fix these before labelling starts and do not change them afterwards. If you
must, log the change and the reason in `project_log.md`.

## Labels

| Label | Criterion | Example indicator |
|---|---|---|
| genuine | The reported issue is present as described, reproduced twice, with request and response saved | Juice Shop marks a challenge solved, or the expected content or behaviour is returned |
| false_positive | All planned checks were run and the issue is not present; the reason for the alert is recorded | Payload reflected but encoded; alert triggered by an unrelated string |
| unverifiable | Could not be confirmed or ruled out | State-dependent or rate-limited behaviour; excluded from accuracy and reported separately |

## Procedure for each finding

1. Open the finding in `data/labels.csv` and read its alert, URL and parameter.
2. Pick the matching WSTG test from the table below and write its ID in `wstg_test`.
3. Reproduce in Burp Repeater against `http://127.0.0.1:3000`. Run the test twice.
4. Save the Repeater item with a comment `link=<finding_id>; note=<what you saw>`,
   then `triage import-burp` the saved file. This keeps your evidence with the label
   without showing it to the model.
5. Fill `label`, `notes` (what you checked and what happened) and `labelled_at` (date).
6. Do not run the model on anything until the whole set is frozen.

## Header and configuration alerts

Many ZAP alerts (missing CSP, X-Content-Type-Options, cookie flags) are about
headers. These are genuine if the header really is missing or wrong in the saved
response, and false positive if it is present and correct (for example, set by
a different response path). Decide once whether informational alerts are in the
dataset (`triage build-set --drop-informational`) and state the choice.

## Common ZAP alerts and their WSTG tests

| ZAP alert (plugin id) | WSTG test |
|---|---|
| SQL Injection (40018 and variants) | WSTG-INPV-05 Testing for SQL Injection |
| Cross Site Scripting, reflected (40012) | WSTG-INPV-01 Reflected XSS |
| Cross Site Scripting, persistent (40014) | WSTG-INPV-02 Stored XSS |
| Path Traversal (6) | WSTG-ATHZ-01 Directory Traversal File Include |
| Content Security Policy Header Not Set (10038) | WSTG-CONF-12 Content Security Policy |
| Missing Anti-clickjacking Header (10020) | WSTG-CLNT-09 Clickjacking |
| X-Content-Type-Options Header Missing (10021) | WSTG-CONF-07 / header review |
| Cookie without HttpOnly / Secure / SameSite (10010, 10011, 10054) | WSTG-SESS-02 Cookie Attributes |
| Cross-Domain Misconfiguration / CORS (10098, 40040) | WSTG-CLNT-07 Cross Origin Resource Sharing |
| Information Disclosure, error messages (90022) | WSTG-ERRH-01 Improper Error Handling |
| Server Leaks Version Information (10036) | WSTG-INFO-02 Fingerprint Web Server |
| Directory Browsing (0) | WSTG-CONF-04 Review Old Backup and Unreferenced Files |

Check each ID against the WSTG v4.2 text before you cite it.

## Intra-rater check on labels

After labelling, re-label a random 25% of findings a week later without
looking at your first labels, and report Cohen's kappa (proposal 6.4).
