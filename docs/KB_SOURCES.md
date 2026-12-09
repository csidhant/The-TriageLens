# Knowledge-base sources and licences

Every source in the knowledge base (`data/knowledge.db`, Module 1): where it comes from, its licence,
and what has been checked. Update this file whenever a source is fetched again or a record is added
by hand.

**Checked and loaded on 2026-12-08.** "URL responds" means an HTTP 200 on that date. Every fetched
file's URL, ref, date, licence and sha256 are in `data/kb/raw/manifest.json`. `kb-ingest` checks the
sha256 again before it parses anything.

## Imported sources (`triage kb-fetch SOURCE`, then `triage kb-ingest SOURCE`, then `triage kb-build`)

| Source | What is kept | Version / ref loaded | Licence (verified from) | Records (docs) | Tag |
|---|---|---|---|---|---|
| MITRE CWE | the 53 weakness entries for the CWE ids in `categories.py`: description, consequences, detection methods, mitigations, mapping note (no code examples) | CWE v5.0 (2026-10-28) | CWE Terms of Use: free to use, copy and distribute with attribution (https://cwe.mitre.org/about/termsofuse.html) | 112 (53) | general |
| MITRE CAPEC | attack patterns linked to those CWEs through a *specific* CWE: description, prerequisites, indicators, consequences, mitigations. The execution flow (attack steps) and the examples are left out | CAPEC v3.9 | CAPEC Terms of Use (https://capec.mitre.org/about/termsofuse.html) | 121 (105) | general |
| OWASP WSTG | every test case, one document per test id | tag `v4.2` (latest release) | CC BY-SA 4.0 (repository `LICENSE`) | 331 (97) | general |
| OWASP Cheat Sheet Series | 24 curated sheets (`kbsources/cheatsheets.py`) | commit `560f4909c65fd272ee04b6c4e4b4c0c94e87f108` | CC BY-SA 4.0 (repository `LICENSE.md`) | 237 (24) | general |
| OWASP Top 10:2025 | the ten risk pages; mapped CWEs become the record's CWE list | commit `3a31f35346c3f4e90f350395124382fa53af2afe` | CC BY-SA 4.0 (repository `LICENSE`) | 33 (10) | general |
| NVD | CVEs for the exact lab software: Juice Shop 20.3.0 and nginx 1.30.6 (`kbsources/nvd.py`, from `lab/docker-compose.yml`) | API 2.0, by CPE | public domain (U.S. government work), NVD terms of use; "This product uses data from the NVD API but is not endorsed or certified by the NVD." | **0**: NVD lists no CVE for either version, and Juice Shop is not in the NVD product dictionary | juice-shop |

Together with the 42 hand-written seed records, the live knowledge base holds **876 records from 314
documents** (snapshot `kb-stats` → `snapshot`). **Frozen** on 2026-12-08 10:08 UTC at snapshot `af32cfcb8ccee5f74ee53c41d7ada420ef196030d32e0afb69cc0d7763cfbf38` (`triage kb-freeze --show`; recorded in `docs/project_log.md`).

**What the importers do to the text.** They remove code blocks, images, HTML, link addresses, the
References and Tools sections, any line that looks like an exploit payload (`kb.PAYLOAD_RE`) and any line
that names Juice Shop or DVWA. The text is then split into chunks of 200 to 380 words (about 300 to 500
tokens). Each record says in its `attribution` field which version it came from and that it was altered.
The payload screen is based on patterns; it is not a guarantee.

**Broad CWEs are not used as links.** MITRE marks CWE 200, 269, 284, 285, 287, 613 and 693 "Discouraged"
or "Prohibited" for mapping (CWE v5.0). Many unrelated CAPEC patterns link to them (for example "Escaping
Virtualization" links to CWE-693). With those links, such patterns crowded the CSP guidance out of a
missing-CSP finding's results. So importers ignore these ids as links (`categories.MAPPING_DISCOURAGED`).
The CWE entries for those ids are still imported.

**Share-alike.** WSTG, the Cheat Sheets and the Top 10 are CC BY-SA 4.0, and the chunks are an
adaptation. A local research database is fine. Anything published from it (for example quoted chunks
in an appendix) must carry the attribution and stay CC BY-SA 4.0.

## WSTG version and the acceptance check

WSTG v4.2 has **no Content Security Policy test**: its configuration tests end at WSTG-CONF-11. On the
development branch (commit `4882c87`, 2026-12-08) the CSP test is **WSTG-CONF-10**, and WSTG-CONF-12 is
"Additional Browser Security Controls". The build plan's "WSTG-CONF-12" matches neither.

Decision (2026-12-08): keep **WSTG v4.2**, because it is a citable release. The Module 1 acceptance check
becomes: for a missing-CSP finding, the **OWASP Content Security Policy Cheat Sheet is in the top 3**,
and no excluded tag ever appears (`tests/test_kbsources.py::test_csp_finding_retrieves_csp_guidance_in_top_3`,
`tests/test_kb_rag.py`). Result on the live knowledge base:
`CS-HTTP-Headers | CWE-693 | CS-Content-Security-Policy`. With the default exclusion, all 150 records
retrieved for the 50 study findings (top 3 each) are tagged `general`.

## Hand-written seed (`data/kb/seed_standards_and_labs.json`, 42 records)

Backup of the file before the 2026-12-08 edits: `data/kb/seed_standards_and_labs.json.bak-20261208`.

| Source | Records | Cited URL(s) | URL responds | Licence | Tag |
|---|---|---|---|---|---|
| MITRE CWE | 18 | `cwe.mitre.org/data/definitions/<id>.html` | yes, all 18 | CWE terms of use (matches) | general |
| OWASP Top 10 **2021** | 10 | `https://owasp.org/Top10/2021/` | yes | CC BY-SA 4.0 (matches the `OWASP/Top10` `LICENSE`) | general |
| OWASP WSTG v4.2 | 3 | three chapter pages | yes, all 3 | CC BY-SA 4.0 (matches) | general |
| DVWA | 6 | `https://github.com/digininja/DVWA` | yes | GPL-3.0 (matches `COPYING.txt`) | dvwa |
| OWASP Juice Shop | 5 | `https://pwning.owasp-juice.shop/` | yes | CC BY-NC-ND 4.0, **corrected 2026-12-08** (was MIT) | juice-shop |

### Text review against the sources (2026-12-08)

- **CWE (18):** each record was compared with the official CWE v5.0 description. All 18 name the right
  weakness and paraphrase it faithfully. Corrections and notes:
  - **Fixed:** `CWE-614` listed CWE-1004 as well. CWE-1004 is the HttpOnly weakness, a different one, and
    it was making HttpOnly findings retrieve the Secure-flag record first. Now `[614]`.
  - **Removed 2026-12-08:** `CWE-942` said "A wildcard on a public, non-sensitive resource can be
    intended behaviour." CWE-942 does not say this. It was project-written false-positive guidance under
    a MITRE attribution, and it fitted the study's CORS findings that the frozen labels mark as false positives.
  - `CWE-693` says a missing CSP header "can be an example". That is a project note, honestly worded,
    and MITRE does discourage CWE-693 for mapping.
  - `CWE-200` also lists CWE-209 (a child of 200). Acceptable.
- **Top 10 2021 (10):** each CWE list matches the official "List of Mapped CWEs" in the `OWASP/Top10`
  repository, and the claims appear on the right page (HSTS in A02, session id in the URL in A07, security
  headers in A05, deny by default in A01). Wording note: the A05 record lists "permissive CORS". The 2021 A05
  text does not mention CORS (A01 does), but A05 maps CWE-942. Kept alongside the imported 2025 pages.
- **WSTG v4.2 (3):** ATHZ and INPV match their chapters. **Fixed:** `WSTG-CONF` said the chapter covers
  error handling, security headers and CORS. In v4.2 error handling is the ERRH chapter and CORS is CLNT-07.
  The record now lists the chapter's real tests.
- **DVWA (6):** checked against the module source code (`vulnerabilities/*/source/low.php`): SQL built from
  `id`, password change by GET with no token, `ping` with the `ip` input, upload with no checks, incrementing
  session ids, login with no lockout. All match. The three XSS pages exist (`xss_r`, `xss_s`, `xss_d`).
- **Juice Shop (5):** checked with harmless GET requests on the running lab (127.0.0.1:3000): `/ftp` lists
  files, `/metrics` is readable without login, `/redirect` returns a verbose TypeError page, and the product
  search route exists. Not tested, because testing them would need an attack: the basket ownership check
  (`JS-ACCESS`) and the XSS challenges (`JS-XSS`).

## Not in the knowledge base

- **HackerOne:** out of scope (build plan, "Reality check").
- **False-positive guidance written for this study:** not added. Anyone who has seen the frozen labels
  would write guidance that fits them, which would bias Condition D's false-positive recall (H3).
  Label-blind false-positive material arrives through the WSTG, Cheat Sheet and CWE imports.
- **Semantic embeddings:** dropped from scope on 2026-12-08. The Windows model server does not serve
  embeddings, and no second embedding server is planned. The knowledge base uses the offline, lexical
  hashed TF-IDF index (`hashing-tfidf-2048`). It matches shared words, not meaning; state this as a limitation.
