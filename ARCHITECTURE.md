# TriageLens architecture

TriageLens is a local workspace for triaging web-scanner findings with a locally hosted LLM. It has two
parts that share code but never share writable data:

1. **The frozen v1 study:** 50 human-labelled findings, prompt v1.0, and stored results for conditions A, B
   and C. Read-only.
2. **The v2 extension:** dashboard, uploads, scanner comparison, five-level triage, a knowledge base and
   Condition D, ZAP scans of the lab and of authorised addresses, detection accuracy, accounts and audit, health checks and one-command setup.

The diagrams are [Mermaid](https://mermaid.js.org/); GitHub draws them.

Everything runs on one Kali VM, except the model server, which runs on the Windows host and is reached over
a private host-only network.

## Deployment

```mermaid
flowchart LR
    subgraph WIN["Windows host"]
        LS["llama-server (CUDA)<br>qwen3.5-9b on :8080"]
    end

    subgraph KALI["Kali Linux VM"]
        BR["Browser<br>http://127.0.0.1:8000"]
        DASH["TriageLens Dashboard<br>Flask, 127.0.0.1:8000"]
        CLI["triage CLI<br>doctor, secrets-init, ..."]
        DB[("SQLite files<br>data/*.db")]
        SEC[("Secrets file<br>~/.config/triagelens, 0600")]
        subgraph LAB["Docker lab (127.0.0.1 only)"]
            JS["Juice Shop :3000"]
            DV["DVWA :4280"]
            BM["OWASP Benchmark :8443"]
            ZP["ZAP daemon API :8090"]
        end
        BR --> DASH
        DASH --> DB
        CLI --> DB
        DASH -.->|"reads"| SEC
        DASH -->|"API key in header"| ZP
        ZP -->|"scans"| JS
        ZP -->|"scans"| DV
        ZP -->|"scans"| BM
    end

    EXT["Authorised targets<br>added by an admin"]
    ZP -.->|"only if in scope"| EXT

    DASH -->|"host-only network<br>192.168.227.1 only"| LS
```

- The dashboard binds to loopback only, and `python -m triage.web serve` refuses any other address.
- The model server must be loopback or an address listed in `TRIAGE_LLM_HOSTONLY` (`safety.assert_local_llm`).
- Only the scan engines send traffic to targets, and only to the lab allowlist or the
  authorised scope (addresses an administrator added with a written authorisation).

## Data flow

How a finding travels from a scan or an upload to a decision. Solid arrows are data; dotted arrows need approval or are read-only.


```mermaid
flowchart TD
    SRC["Inputs:<br>Lab apps, authorised sites,<br>ZAP / Burp reports,<br>OWASP / CWE sources"]

    subgraph ING["Ingestion & Guards"]
        GATE{"Scan guard<br>+ input layer"}
        RUN["Scan Runner<br>(scans.py)"]
        UPL["Upload Parser<br>(parsers/upload.py)"]
        KBI["Pinned Importers<br>(kbsources/)"]
        GATE -->|"Dashboard scan"| RUN
        GATE -->|"Report upload"| UPL
        GATE -->|"Knowledge import"| KBI
    end
    SRC --> GATE

    subgraph ENG["Scan Engines (lab + authorised scope)"]
        ZAP["OWASP ZAP 2.17<br>spider, AJAX spider,<br>passive + active rules"]
        BIN["Built-in Checks<br>headers, cookies, TLS"]
        ADV["AI Advisor<br>proposes follow-up scans"]
    end
    RUN -->|"Quick / Full / Specific"| ZAP
    RUN -->|"GET only"| BIN
    RUN -->|"AI-Assisted"| ADV
    ADV -.->|"admin approval"| RUN

    subgraph PROC["Processing"]
        UNI["Unified Findings<br>normalise, dedup,<br>23 categories"]
        KB[("Knowledge Base<br>876 records, frozen")]
    end
    ZAP -->|"alerts + evidence"| UNI
    BIN -->|"findings"| UNI
    UPL -->|"imported findings"| UNI
    KBI -->|"chunk, screen, hash"| KB

    subgraph AI["AI Analysis (local model only)"]
        RET["Retrieval<br>K1..Kn"]
        LLM["Local LLM<br>qwen3.5-9b, prompt rag-2.0"]
        CHK["Evidence Checker<br>cited IDs + exact quotes"]
        CLS{"Class Rules<br>(code, not wording)"}
        RET --> LLM --> CHK --> CLS
    end
    UNI -->|"evidence E1..En"| RET
    KB -->|"references"| RET

    subgraph HUM["Human Decision"]
        VER["Deterministic Verifier<br>(verify.py)"]
        MAN["Manual Verification<br>who, when, note"]
        LVL{"Final Level"}
        VER --> LVL
        MAN --> LVL
    end
    CLS -->|"Likely / Potential /<br>Needs Manual / FP"| LVL
    UNI --> VER

    subgraph OUT["Outputs"]
        DASH["Dashboard<br>Scans, Issues, Findings"]
        REP["Reports<br>PDF, HTML, CSV, MD,<br>JSON, SARIF"]
        CMP["Scanner Comparison"]
        EVA["Detection Accuracy<br>OWASP Benchmark"]
    end
    LVL -->|"Confirmed only from<br>verifier or person"| DASH
    DASH --> REP
    UNI --> CMP
    UNI --> EVA

    STUDY[("Frozen v1 Study<br>50 labels, prompt v1.0,<br>results A/B/C")]
    STUDY -.->|"read-only"| DASH
```

The AI layer reads findings and writes its answers into its own store. It never talks to targets.
"Confirmed" can only come from a person (a frozen label, or a manual verification with who and when) or from a
deterministic verifier (`verify.py`: one GET to the target and a header test in code), never from model output
(`levels.final_level`, `levels.decide`; `tests/test_module5.py` proves it).

Module 5 for scan findings:

```mermaid
flowchart TD
    SF["Scan finding"] --> TF["Build evidence<br>E1 request, E2 response, E3 matched text"]
    TF --> RK["Retrieve knowledge<br>K1..Kn"]
    RK --> AN["analysis.py<br>prompt rag-2.0 (frozen)"]
    AN --> LLM["Local LLM"]
    LLM --> CK["Checker<br>IDs exist, quotes exact"]
    CK --> CL{"analysis.classify"}
    CL -->|"Likely / Potential /<br>FP / Needs Manual"| FA[("finding_analyses<br>CHECK refuses Confirmed")]
    SF --> VR["verify.run<br>one pinned GET, in scope only"]
    SF --> PM["Person on the finding page<br>note required"]
    VR --> FV[("finding_verifications<br>who, when")]
    PM --> FV
    FA --> DEC{"levels.decide"}
    FV --> DEC
    DEC --> FIN["Final class<br>computed, never stored"]
    FIN --> RPT["scanreport.build<br>summary + technical report"]
```

Module 6, detection accuracy (`evalv2/`). This is kept apart from triage accuracy (`accuracy.py`, page "Triage
accuracy"):

```mermaid
flowchart TD
    OB["OWASP Benchmark 1.2<br>pinned image"] --> LBL["expectedresults-1.2.csv<br>OWASP's own labels"]
    LBL --> SUB["Stratified subset<br>200 items, sha256"]
    SUB --> GT[("gt_sets / gt_items<br>frozen by triggers")]
    PR["prereg.Spec<br>registered before the run"] --> HC{"Hash check<br>file = DB = spec"}
    GT --> HC
    HC -->|"match"| RUNG["detect.run_group"]
    HC -->|"mismatch"| STOP["Run refused"]
    RUNG --> Z["ZAP default active scan<br>seeded with crawler requests"]
    RUNG --> B["Built-in GET checks"]
    Z --> EF[("eval_findings")]
    B --> EF
    EF --> AIA["AI analysis per<br>category, endpoint, parameter"]
    EF --> M["match.score<br>zap, framework, framework_ai"]
    AIA --> M
    M --> ER[("eval_runs + eval_results<br>insert-only")]
    ER --> MT["evalv2.metrics<br>n/a when a denominator is 0"]
    MT --> PG["Detection accuracy page"]
```

## Storage: one SQLite file per concern

| File | Owner module | Contents | Written by |
|---|---|---|---|
| `data/register.db` | `register.py` | v1 study: findings, frozen labels, runs, outputs, scores | CLI only; the dashboard opens it with `mode=ro` |
| `data/labels.csv` | `register.py` | frozen labels, sha256 `18dc8666…a674` | never again |
| `data/web_users.db` | `web/auth.py` | accounts, scrypt hashes, TOTP secrets, lockout, audit log | dashboard |
| `data/uploads.db` + `data/uploads/` | `uploads.py` | per-user uploaded reports and parsed findings | dashboard |
| `data/scans.db` + `data/scans/` | `scans.py`, `scanfindings.py`, `scanadvisor.py`, `findingtriage.py` | scan targets (approval state), jobs, events, unified findings, AI proposals; AI analyses, verifications and analysis batches (Module 5); ZAP report and `scan-N.findings.json` files | dashboard |
| `data/knowledge.db` | `kb.py` | knowledge records, index, freeze record, Condition D analyses | CLI (`kb-*`, `rag-analyse`), dashboard (D runs) |
| `data/evaluation.db` | `evalv2/store.py` | Module 6: frozen ground-truth sets and items, evaluation groups and their log, the scan's findings, AI analyses, runs per system and raw outcomes (no metrics stored) | CLI (`gt-freeze`, `eval-detect`) and the admin run button |
| `data/groundtruth/` | `evalv2/groundtruth.py` | OWASP Benchmark 1.2 expected results and crawler file (GPL-2.0, from the pinned image), the 200-item subset CSV | `triage gt-build-benchmark` |
| `data/kb/raw/` | `kbsources/` | downloaded sources and `manifest.json` (sha256) | `triage kb-fetch` |
| `~/.config/triagelens/secrets.env` | `secretstore.py` | Secrets, outside the project, mode 0600: Flask session key, MFA encryption key, ZAP API key, DVWA lab DB password (Module 10) | `triage secrets-init` (the launcher runs it on first start) |
| `data/logs/triage.jsonl` | `logs.py` | Structured log: one JSON object per line (every audit event, scan job outcomes); secrets dropped or redacted; rotates at 1 MB, 5 files | written as events happen |

Migrations (Module 10) are plain numbered SQL files, `src/triage/migrations/<database>/NNNN_name.sql`, for
scans, uploads, knowledge, evaluation and web_users. `migrate.py` applies pending files in order, each in a
transaction, and records each in a `schema_version` table (number, name, sha256 of the file, time); it also keeps
`PRAGMA user_version` in step. A file changed after it was applied, a gap in the numbering, or a database newer
than the program is refused. Databases from before Module 10 have their earlier steps recorded on first open.
`triage db-versions` lists what each database has applied. The study register has no migrations: it is frozen.

## Code map (`src/triage/`)

| Area | Modules | Role |
|---|---|---|
| Data model | `schema.py` | `Finding`, `Evidence` (E1..En), `TriageOutput` (the model's JSON contract) |
| Import | `parsers/zap.py`, `parsers/burp.py`, `parsers/upload.py`, `dedup.py` | Scanner reports into `Finding`; untrusted-upload reader with size, entity and count caps |
| Study | `register.py`, `prompts.py` (v1.0, frozen), `evaluate.py`, `llm.py`, `checker.py`, `scoring.py`, `metrics.py`, `results.py`, `report.py` | Conditions A/B/C, citation checker, blind scoring, statistics, reports |
| Triage levels | `levels.py`, `export.py` | Five levels decided by code; Markdown, CSV and HTML downloads |
| Comparison (Module 4) and accuracy | `normalise.py`, `compare.py`, `categories.py`, `accuracy.py` | One severity/confidence scale and name-to-CWE table; the plan's weighted greedy matching (0.7) over unified findings from scans, imports and the register; study categories and TP/FP/TN/FN |
| Knowledge base (Module 1) | `kb.py`, `embed.py`, `kbsources/` (`chunk`, `cwe`, `capec`, `wstg`, `cheatsheets`, `top10`, `nvd`) | Records with source tags, payload screen, offline hashed TF-IDF index, snapshot hash and freeze, pinned importers |
| Detection accuracy (Module 6) | `evalv2/groundtruth.py`, `store.py`, `match.py`, `metrics.py`, `prereg.py`, `detect.py` | Ground truth built from OWASP's own labels and frozen by sha256; pre-registered matching rules and the "with AI" filter; metrics with n/a reasons and a paired McNemar test; the detection run (ZAP seeded with the Benchmark crawler's requests, built-in checks, AI pipeline) scored as three systems |
| AI analysis and classes (Module 5) | `analysis.py`, `rag.py`, `findingtriage.py`, `verify.py`, `levels.py`, `scanreport.py`, `injection.py` | Condition D prompt `rag-2.0` (frozen; structured fields: condition_present, resource_sensitivity, exploitability_evidence, missing_evidence); class rules in code; `rag.py` runs D on the study set and keeps the `rag-1.0` reader; AI analysis of scan findings in batches; deterministic header verifier; three layers and the final class; duplicate and same-parameter hints; prompt-injection warnings on evidence; executive summary and technical report (Markdown, HTML, JSON, SARIF 2.1.0) |
| Scanning (Module 2) | `safety.py`, `scanguard.py`, `zapapi.py`, `scans.py` | Lab allowlist, one builder for every scope pattern given to ZAP (`scanguard.origin_regex`, which treats a default port as the same site), SSRF and DNS-rebinding checks, loopback ZAP client (API key in a header, AJAX spider limited to one browser, status polls retried), targets, job runner with quotas and a free-memory guard |
| Targeted scans (Module 3) | `categories.yaml`, `scancats.py`, `engines/` (`base`, `zap_engine`, `builtin_engine`), `scanfindings.py`, `scanadvisor.py` | Category map, profiles (Quick, Full, Specific, Custom, AI-Assisted), engine interface, built-in GET checks, unified findings, AI proposals (prompt `advisor-1.0`) |
| Scope, logins, standards, reports (VAPT additions) | `scanguard.Scope`, `scans.py` (authorised scope, schedules, exclusions), `scanauth.py`, `standards.py` + `standards.yaml`, `techdetect.py`, `pdfdoc.py`, `reportpdf.py` | Authorised scope beyond the allowlist (who authorised it; public addresses only when marked); login methods form/json/basic/header with the secret Fernet-encrypted (HKDF from TRIAGE_TOTP_KEY), deleted at job end and redacted from evidence and the saved ZAP report; standard profiles and compliance coverage (never a compliance verdict); technology fingerprints from responses already received; dependency-free PDF writer; executive, technical, compliance and retest reports; repeat scans run by a background thread through `create_job` |
| Dashboard | `web/__init__.py` (routes), `web/auth.py`, `web/data.py`, `web/templates/` | Flask app with no JavaScript; inline SVG charts |
| Interface (redesign, 2026-12-14) | `issues.py`, `practice.py`, `templates/_ui.html`, `templates/scan_new.html`, `web/static/fonts/` | Findings grouped into issues for display only (no count or class changes); the list of public practice sites (grants nothing by itself); shared template macros; the self-hosted Inter font |
| Scan history (Module 9) | `scanhistory.py` | Validated filters (search, dates, state, severity, engine, target, admin-only user) and pagination in SQL with the owner always ANDed in; the previous scan of a target for the comparison link |
| Dashboard UX (Module 8) | `home.py`, `web/status.py`, `templates/base.html`, `templates/home.html` | Home summary built from stored scan and upload data (no model call, no scan); sidebar with the frozen research pages in a folded group; top-bar status chips ("Scanner", "AI model") for the model and ZAP (probed with a 1 s timeout, cached 30 s, never probed in tests) |
| Glue | `cli.py`, `migrate.py`, `migrations/` | `triage` command; numbered SQL migrations with `schema_version` |
| Engineering rules (Module 10) | `web/forms.py`, `secretstore.py`, `logs.py` | The one input layer (pydantic models for every form, query and upload; routes never read `request.*`); secrets file outside the project and MFA secrets encrypted (Fernet); structured JSON-lines log with secret redaction |
| Look and feel (release) | `web/static/app.css`, `web/static/logo.svg`, `templates/base.html` | One design system built on colour tokens: light and dark themes (Account page, cookie `triage_theme`, or the system setting), severity and level colours shared by badges and charts, skip link, focus rings, responsive layout, reduced motion and print styles; still no JavaScript and no inline style |
| Health and setup (release) | `doctor.py`, `sysinfo.py`, `scripts/setup.sh`, `templates/health.html` | `triage doctor` / `make doctor` and the admin System health page: Python, memory, CPU, disk, kali.env, secrets file (values never shown), database schema versions (read-only), frozen-study hashes, Docker, lab ports, ZAP and model, each with its fix. `setup.sh` installs and configures in one command and is safe to re-run. `sysinfo` also feeds the scan memory guard |

## Dashboard routes

| Area | Routes | Who |
|---|---|---|
| Sign-in | `/login`, `/mfa`, `/mfa/setup`, `/password`, `/logout`, `/account` | everyone; the dashboard answers only to the host names `127.0.0.1` and `localhost` (others get a plain 400) |
| Dashboard (Module 8) | `/home` (landing page after sign-in): scan counts, open findings by severity and category, class of every scan finding, the needs-a-decision queue, recent scans and uploads | signed-in users; a user sees only their own scans and uploads (admin: all) |
| Study (read-only) | `/`, `/findings`, `/findings/<id>`, `/triage`, `/triage/download`, `/accuracy` (Triage accuracy), `/runs`, `/results`, `/report`, `/about` | signed-in users |
| Comparison | `/compare`, `/compare/download` (JSON with every score) | signed-in users; scans and imports only their own (admin: all) |
| Condition D | `POST /findings/<id>/rag` | admin |
| AI analysis and verification of scan findings | `/scans/<id>/findings/<fid>`, `POST /scans/<id>/analyse`, `POST /scans/<id>/findings/<fid>/verify`, `/scans/<id>/report?fmt=md\|html\|json` | the scan's owner (or admin); others get 404 |
| Detection accuracy | `/evaluation` (stored frozen runs only), `POST /evaluation/run` (only a pre-registered spec) | read: signed-in users; run: admin |
| Knowledge | `/knowledge` | signed-in users (read-only) |
| New scan | `/scans/new?target_id=&target=&profile=` (the form only; `POST /scans/start` decides) | signed-in users; only admins are offered attack profiles and the scope list |
| Scans | `/scans` (history: `q`, `from`, `to`, `state`, `severity`, `engine`, `target`, `user` (admin), `page`), `/scans/<id>?tab=overview\|issues\|ai\|reports\|tech\|details` (config, timings, link to compare with the previous scan of the target), `POST /scans/start`, `POST /scans/<id>/stop`, `POST /scans/<id>/proposals/<pid>` (admin) | see `SECURITY.md` for who may start what |
| Targets | `/targets`, `POST /targets/new`, `POST /targets/<id>/decide` (admin), `POST /targets/scope` and `POST /targets/scope/<id>/revoke` (admin: authorised scope) | request a target; admins see the approval queue and manage the authorised scope |
| Reports and repeat scans | `/scans/<id>/report?fmt=pdf\|exec_pdf\|csv\|md\|html\|json\|sarif`, `/scans/<id>/compliance?std=…&fmt=html\|pdf\|csv\|json`, `/compare/retest?a=scan:N&b=scan:M&fmt=pdf\|csv\|json`, `POST /schedules/<id>` (pause, resume, delete) | the scan's or schedule's owner (or admin); others get 404 |
| Uploads | `/uploads`, `POST /uploads/new`, `/uploads/<id>`, `/uploads/<id>/findings.csv`, `POST /uploads/<id>/delete` | owner (or admin) |
| Admin | `/admin/users`, `/admin/users/<id>`, `/admin/users/<id>/edit`, `/admin/audit`, `/admin/scan-settings`, `/admin/health` (System health) | admin |
| Appearance | `POST /account/theme` (system, light or dark; a cookie, no account change) | signed-in users |

## Design rules

1. **Frozen study untouched:** labels, prompt v1.0 and the A/B/C results are never written by new features.
2. **Separate stores:** one SQLite file per concern; no merge into a single database (build plan, Module 10).
3. **Code decides levels:** the model's wording never sets a class. Only a human label gives "Confirmed".
4. **Three layers kept apart:** scanner evidence, AI interpretation ("AI, not verified") and manual verification.
5. **Local only:** evidence never leaves the machine; the model and ZAP API addresses are checked in code.
6. **Authorised targets only:** scans are refused unless the target passes `scanguard`: the lab allowlist or the
   authorised scope.
7. **Reproducible:** prompts, labels and knowledge snapshots are hashed and frozen before experiments.

## Known deviations from the v2 build plan

- Scan jobs run in **background threads** of the dashboard process (`scans.Manager`), not in a separate
  worker process. When the dashboard starts, jobs left unfinished by an earlier process are marked failed.
- The plan's ownership proof (token file or DNS TXT record) is not built. Instead, an administrator records in writing
  who authorised an address and confirms it; the entry is audited and can be revoked.
- One scan runs at a time in total (the plan allows 2 overall), because each job resets the shared ZAP session.
- Scan progress is shown by page refresh, not SSE or WebSockets: the dashboard's CSP (`default-src 'none'`,
  no JavaScript) rules out a live stream.
- Scan targets (`scan_targets` in `data/scans.db`) can be approved only when they are on the lab allowlist
  or in the authorised scope, so approval records consent but never widens scope. Users may start passive scans of their own approved
  targets; active and module scans stay admin-only. Each job starts a fresh ZAP session.
- Ownership is keyed by the unique username (`username`/`owner` columns, updated on rename by
  `scans.rename_owner`), not a numeric `owner_id`. Comparisons are not stored: they are computed from sources the
  user owns. Evaluations are global (admins run them; everyone signed in may read them).
- Detection ground truth is the OWASP Benchmark only. DVWA would need labels written and reproduced by a person,
  and the Burp row is not run (no scanner in Burp Community, no Pro export). Evaluation runs are threads of
  the dashboard or a CLI process; a group whose process has gone is marked failed.
- Knowledge retrieval uses the offline **hashed TF-IDF** embedder. Semantic embeddings were dropped from scope.
- The plan's `kb/importers/` package is `triage/kbsources/`, and `kb/SOURCES.md` is `docs/KB_SOURCES.md`.
- Unified scan findings are a separate record (`scanfindings.ScanFinding`, table `scan_findings`), not new fields on
  `schema.Finding`, because that schema feeds the frozen prompt v1.0. Severity uses ZAP's four levels
  (High, Medium, Low, Informational); one normalised cross-tool scale is Module 4's job.
- Imports stay in `uploads.db` with an `engine` column (`zap-import`, `burp-import`). They are not rows in
  `scan_jobs`: that table drives the scan rate limits, and an import should not count as a scan. The Compare
  page reads both through one unified format, so they compare the same way.
- A comparison is computed when the page is opened, not stored. "Store the score" is met by showing each
  pair's score parts on the page and in the JSON download.
- The built-in engine has no SSRF or access-control checks: these need state-changing or authenticated
  requests. `ssrf` relies on ZAP (rule 40046 needs an add-on), and `access_control` is assisted-manual.

See `SECURITY.md` for the threat model and `docs/KB_SOURCES.md` for knowledge sources.
