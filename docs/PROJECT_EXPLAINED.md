# TriageLens explained

*A complete description of the project: the problem, the research study, the platform built on top of it,
the results so far and what they do and do not show. Written for a reader who has never seen the project.
Every number here comes from a stored run; where something has not been measured, this document says so.*

---

## 1. In one paragraph

Web vulnerability scanners such as OWASP ZAP and Burp Suite report many issues that turn out not to be real
(false positives), and a tester has to check each one by hand. **TriageLens** asks whether a small language model
running **locally** (so client evidence never leaves the machine) can help with that triage if it is made to
**ground** every judgement in numbered pieces of scanner evidence. The project has two parts. The first is a
**frozen research study**: 50 human-labelled findings from OWASP Juice Shop, tested under fixed conditions with
pre-set statistics. The second is a **platform** built afterwards at the supervisor's request: a Flask
dashboard with lab-only scanning, report import and comparison, retrieval-augmented analysis, a
five-level classification decided by code, detection accuracy against independent ground truth, roles and MFA.

---

## 2. The problem

1. **Alert noise.** Scanners raise many false positives; triage is slow manual work.
2. **Scanners disagree.** Burp and ZAP name, rate and locate the same issue differently.
3. **Privacy.** Pasting HTTP evidence (cookies, tokens) into a cloud chatbot leaks client data.
4. **No measured accuracy.** A tool's "confidence" value is not its accuracy; testers rarely know real
   false-positive and false-negative rates.
5. **Hallucination.** A language model can state things the evidence does not support.

The project's answer is a local model, numbered evidence it must cite word for word, an automatic checker
for those citations, and a person who always makes the final call.

---

## 3. The research study (v1, frozen)

### 3.1 Questions and hypotheses

| ID | Question |
|---|---|
| SQ1 | How accurately does the model triage findings (genuine or false positive) with and without evidence? |
| SQ2 | How often does it make claims the evidence does not support? |
| SQ3 | How stable are its verdicts across repeated runs? |
| SQ4 | What does it cost (time per answer, invalid output)? |
| H1 | Grounding (condition C) lowers the unsupported-claim rate compared with no evidence (B). |
| H2 | Grounding changes triage accuracy (C compared with B, paired). |

### 3.2 Data

- **Target:** OWASP Juice Shop in a local Docker lab, scanned with ZAP (baseline, full, authenticated and deep
  plans in `lab/plans/`) and Burp Suite Community (manually saved items).
- **Findings:** 102 raw findings, de-duplicated to a working set of **50** (`dedup.py`: method, normalised
  path, parameter, CWE or name).
- **Labels:** each of the 50 was verified by hand in the lab against written criteria
  (`docs/labelling_criteria.md`): **15 genuine, 35 false positive**. The label file is frozen by SHA-256
  (`18dc8666…a674`).
- **Model:** qwen3.5-9b served by llama.cpp on a Windows host over a private host-only network, temperature 0.2,
  fixed seed; the model file digest is recorded.

### 3.3 Conditions

| Condition | What decides the verdict |
|---|---|
| A | ZAP's own confidence value (baseline, ZAP findings only) |
| B | The model, given only the alert name, description, URL and CWE (ungrounded) |
| C | The model, also given numbered evidence `E1..En` (request, response excerpt, matched text) and told to quote it exactly (grounded) |
| D | Added later (v2): C plus retrieved knowledge `K1..Kn` and a structured prompt `rag-2.0`. Kept apart from the frozen study |

Each of B and C ran **3 times** on all 50 findings (300 valid answers). Prompt **v1.0** is frozen
(`prompts.py`, SHA-256 `2204acff…`). Every answer is validated against a JSON schema, and the **citation
checker** (`checker.py`) confirms that each cited evidence ID exists and each quotation appears in that
evidence word for word.

### 3.4 Results (from `results/results_qwen3.5-9b.md`)

| Measure | A | B | C |
|---|---:|---:|---:|
| Accuracy (95% CI) | 50.0% [36.4, 63.6], n=44 | 24.0% [12.0, 36.0] | 30.0% [18.0, 44.0] |
| Abstained ("uncertain") | 0.0% | 66.0% | 0.0% |
| Unsupported claims (blind manual sample, 30 each) | n/a | 46.9% (45/96) | 17.4% (23/132) |
| Same verdict in every repeat | n/a | 98.0% | 88.0% |
| Median seconds per answer | n/a | 12.5 | 16.5 |
| Invalid JSON after retry | n/a | 0.0% | 0.0% |

- **H1:** supported. Wilcoxon signed-rank on per-finding unsupported-claim rates, n = 30, p < 0.001,
  rank-biserial r = −0.94 (C has fewer unsupported claims).
- **H2:** not supported. Exact McNemar, B right only 9, C right only 12, p = 0.664; C − B = +6.0 points
  (95% bootstrap CI −12.0 to +24.0).
- **The key failure:** grounded C called **30 of the 35 false positives "genuine"** (85.7%). The model
  confuses "the condition is present in the evidence" with "this is exploitable".
- Intra-rater agreement on the manual scores was low (Cohen's kappa 0.19 to 0.37 on 15 re-scored items), a
  stated limitation.

**Conclusion of v1:** grounding makes answers traceable but not more correct. That finding motivated v2.

---

## 4. The platform (v2), module by module

The supervisor asked for ten modules. Each has a written acceptance check ("done when"), and each check is an
automated test in `tests/test_moduleN.py` or the named test files.

| # | Module | What it does | Acceptance evidence |
|---|---|---|---|
| 1 | Knowledge base and RAG | 876 records from 314 documents: MITRE CWE and CAPEC, OWASP WSTG v4.2, 24 OWASP Cheat Sheets, OWASP Top 10:2025, NVD (lab software), and 42 hand-checked summaries. Fetched once with a SHA-256 manifest, chunked, indexed offline (hashed TF-IDF), frozen at snapshot `af32cfcb…`. Every record has a source tag so lab-specific knowledge (Juice Shop, DVWA) can be excluded to avoid answer leakage | `test_kb_rag.py`, `test_kbsources.py`, `docs/KB_SOURCES.md` |
| 2 | Scanning from the dashboard | Targets need an authorisation tick and approval; only lab origins or addresses an admin put in the authorised scope (with a recorded authorisation) can be approved. One scan at a time, quotas, cool-down, time limits, stop button. Scan guard: allowlist, private addresses only, DNS pinned for the whole job | `test_scans.py` (refusals of public and metadata addresses, DNS rebinding) |
| 3 | Targeted scans | 23 vulnerability categories in `categories.yaml`, mapped to real ZAP 2.17.0 rule IDs; profiles Quick, Full, Specific, Custom and AI-Assisted (the model proposes categories, an admin approves). ZAP plus built-in GET-only checks; one unified finding format | `test_engines.py`; live Specific-SQLi scan on DVWA ran only the six SQLi rules |
| 4 | Import and comparison | ZAP JSON/XML and Burp XML uploads (untrusted, capped); one severity and confidence scale; weighted matching (CWE or category 0.4, endpoint 0.3, parameter 0.2, evidence 0.1; match at 0.7) | `test_module4.py` (10 ZAP + 10 Burp hand-built, buckets declared beforehand) |
| 5 | AI analysis and five levels | Prompt `rag-2.0` asks separately whether the condition is present and whether exploitation is evidenced. **Classes are decided by code**: Confirmed, Likely, Potential, Needs Manual Verification, False Positive. Confirmed comes only from a deterministic verifier or a person. Three layers kept apart on screen: scanner evidence, AI interpretation ("AI, not verified"), manual verification | `test_module5.py` proves no code path writes Confirmed from model output |
| 6 | Detection accuracy | Ground truth from the OWASP Benchmark 1.2 authors' own labels (no project-written labels), 200-case subset, frozen by hash; matching rules pre-registered before the run | `test_module6.py`; `docs/preregistration_detection.md` |
| 7 | Roles and ownership | Roles admin and user. Every route that loads a record by id goes through one helper; another user's record is a 404, admin routes are a 403 and audited | `test_module7.py` (routes enumerated from the app) |
| 8 | Dashboard (redesigned 2026-12-14) | Dashboard, three-step New scan form, scan pages with tabs and grouped issues, target cards, short sidebar with the frozen study folded away, scanner and AI status, severity colours, SVG charts, no JavaScript | `test_module8.py` |
| 9 | Scan history | Search, date, state, severity, engine, target and user filters with pagination, all in SQL with the owner always in the query; "compare with previous scan of this target" | `test_module9.py` (320 filter combinations as each of two users) |
| 10 | Engineering rules | Numbered SQL migrations with `schema_version`; one pydantic input layer; secrets outside the project and MFA secrets encrypted; structured JSON log; audit of scans, approvals, imports and exports | `test_module10.py` |

**After the ten modules (release, 2026-12-09):**
- Security review in two rounds, with ten fixes (`docs/SECURITY_REVIEW.md`). The second round found the cause of a
  VM freeze during a Full scan: ZAP's AJAX spider opened one headless browser per CPU core (8). It now opens one.
  A free-memory guard refuses heavy scans when the machine is low on RAM.
- Easy to run: `./scripts/setup.sh` (one-command install), `triage doctor` / `make doctor` and the admin System
  health page (each problem with its fix), and a launcher that keeps going when the model is offline.
- Look and feel: one colour system with light and dark themes, colour-coded severities and classes, and a
  getting-started checklist on the Dashboard and a plain-language "How it works" page.
- Published under the MIT licence; third-party data keeps its own licence (`LICENSE`).

---

## 5. Results produced by v2 (all from stored runs)

### 5.1 Condition D on the 50 study findings (2026-12-09)

qwen3.5-9b, prompt rag-2.0, k = 3 retrieved records, Juice Shop and DVWA knowledge excluded, snapshot
`af32cfcb…`. All 50 answers valid. **Classes:** Likely 2, Potential 31, Needs Manual Verification 17.
Model verdicts: genuine 37, uncertain 12, false positive 1. The citation checker passed on 41 of 50. Mean 48 s per
finding.

**Not yet available:** D's accuracy. The outputs still have to be read by hand, and H3 to H5 (D compared with C)
have not been tested. No D accuracy figure exists and none should be quoted.

### 5.2 Detection accuracy on OWASP Benchmark 1.2 (pre-registered, 2026-12-09)

Spec `benchmark-1.2-s200-v1`: 200 items (SQL injection, XSS, command injection, path traversal, insecure cookie;
20 vulnerable and 20 safe each, seed 2026). ZAP 2.17.0 default active policy, seeded with the Benchmark
crawler's own requests. Run time 68 minutes.

| System | TP | FP | TN | FN | Recall | Precision | FPR | Accuracy | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ZAP | 44 | 4 | 100 | 56 | 44.0% | 91.7% | 3.8% | 70.6% | 59.5% |
| Framework (ZAP + built-in checks) | 44 | 4 | 100 | 56 | 44.0% | 91.7% | 3.8% | 70.6% | 59.5% |
| Framework with AI | 44 | 4 | 100 | 56 | 44.0% | 91.7% | 3.8% | 70.6% | 59.5% |

By category, all three systems are identical: insecure cookie recall 100%, command injection 60%, XSS 60%,
SQL injection 0% (3 FP), path traversal 0% (nothing reported). The built-in checks added no scored result. The AI
classed none of the 48 analysed locations False Positive (Potential 25, Needs Manual Verification 23), so its
filter removed nothing. **H6** (the framework with AI has a lower FPR than ZAP at no more than a 10-point recall
loss): exact McNemar on the 200 paired items, 0 discordant items, p = 1.0. Burp was not run (Community has
no scanner). Interpreting H6 is the student's task.

### 5.3 Live checks

On 2026-12-08 the dashboard ran Quick, Full, Specific (SQLi on DVWA) and AI-Assisted scans live. The Full scan
on Juice Shop produced 124 unified findings. It also exposed a real bug: results were read only from the first
400 of 667 ZAP alerts, so the active-scan SQL injection alert was lost. The bug was fixed and has a regression test. The
deterministic verifier reproduced three header and banner findings on live Juice Shop.

---

## 6. Architecture

Where everything runs:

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

    DASH -->|"host-only network<br>192.168.227.1 only"| LS
```

How a finding travels from a scan to a decision:

```mermaid
flowchart TD
    SRC["Inputs:<br>Lab web apps,<br>ZAP / Burp reports,<br>OWASP / CWE sources"]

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
        DASH["Dashboard<br>Dashboard, Scans, Findings"]
        REP["Reports<br>HTML, CSV, MD, JSON"]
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

**Storage, one SQLite file per concern:**
- `register.db`: the frozen study, opened read-only;
- `knowledge.db`: knowledge base and condition D;
- `scans.db`: dashboard scans, unified findings, AI analyses and verifications;
- `uploads.db`: imported reports;
- `evaluation.db`: ground truth (with triggers that refuse UPDATE and DELETE), detection runs and outcomes;
- `web_users.db`: accounts, encrypted MFA secrets, audit log.

Migrations are numbered SQL files. Secrets live in `~/.config/triagelens/secrets.env`, outside the project.

**Flow of a finding:**

1. A scan or an upload produces unified findings.
2. Each finding becomes evidence `E1..En`, with secrets redacted.
3. The retriever adds knowledge `K1..Kn`.
4. The local model answers in a fixed JSON shape.
5. The checker verifies the model's citations and quotations.
6. Code decides the class.
7. A person, or the deterministic verifier, confirms or rejects the finding. The model never can.

Details: `ARCHITECTURE.md`.

---

## 7. Security in brief

The dashboard has:
- scrypt password hashes;
- TOTP MFA with replay protection;
- account lockout;
- CSRF tokens on every form;
- a strict Content Security Policy with no JavaScript;
- ownership checks on every record;
- admin-only active scanning;
- an SSRF-resistant scan guard (allowlist or admin-authorised scope, private addresses unless explicitly marked public, DNS pinning);
- authenticated scans (form, JSON, Basic or session header) with the secret encrypted, deleted after the scan and redacted from evidence;
- standard-based scans and compliance views (OWASP Top 10, API Top 10, CWE Top 25, PCI DSS, NIST SP 800-53, ASVS, ISO 27001, WSTG), stated as mappings, not certifications;
- PDF reports (executive, technical, compliance, retest), repeat scans, path exclusions and technology detection;
- capped and entity-safe upload parsing;
- CSV formula escaping;
- secrets kept outside the project;
- a redacted structured log.

The full review, with five issues found and fixed and the accepted residual risks, is in
`docs/SECURITY_REVIEW.md`. The rules are in `SECURITY.md`.

---

## 8. What the project does not claim

- No accuracy for condition D, and no test of H3 to H5. The D outputs are unread.
- Detection accuracy covers one target, a 200-item subset of OWASP Benchmark, with one run.
- Burp is in the import and comparison features only. There is no Burp scanner row, because Community has no scanner.
- The model never confirms a vulnerability. "Confirmed" needs the deterministic verifier or a person.
- Condition D is retrieval, not training or fine-tuning.
- Intra-rater agreement on the manual scoring was low (kappa 0.19 to 0.37), and a second rater is still needed.

---

## 9. Running it

First time: `./scripts/setup.sh` (installs, creates `kali.env` and the secrets file, asks for the first admin,
runs the health check). Then start the model server on Windows and run `./scripts/Start_TriageLens.sh`
(or `make start`). The launcher:
1. creates the secrets file if it is missing;
2. checks the model server (a warning only: everything except AI analysis works without it) and free memory;
3. starts the lab and ZAP;
4. serves the dashboard at `http://127.0.0.1:8000`.

`make doctor` checks everything at any time. The README has a troubleshooting table.

Tests: `python -m pytest -q` (383 tests, about 91% line coverage). Step-by-step setup is in `docs/KALI_SETUP.md`
and the user guide.

---

## 10. Repository map

| Path | What it holds |
|---|---|
| `src/triage/` | The Python package: parsers, register, prompts, checker, metrics, knowledge base, RAG, scanning, uploads, comparison, evaluation, dashboard |
| `src/triage/web/` | Flask app: routes, `forms.py` input layer, `auth.py`, templates, CSS, logo |
| `src/triage/migrations/` | Numbered SQL migrations per database |
| `tests/` | 383 tests, one file per module plus the original pipeline tests |
| `data/` | Frozen study (register, labels, frozen prompt copy), knowledge base and sources, OWASP Benchmark ground truth, evaluation database |
| `results/` | Frozen v1 result tables and per-finding report |
| `scoring/` | Blind manual-scoring packs and sheets |
| `lab/` | Docker Compose lab, nginx gateways, ZAP plans, raw ZAP reports, version record |
| `scripts/` | Launchers, the pre-push safety check, study helper scripts |
| `docs/` | All documentation (see `docs/README.md`) |

---

## 11. Glossary

| Term | Meaning |
|---|---|
| Finding | One issue reported by a scanner at one location |
| False positive (FP) | A reported issue that is not real |
| Grounding | Making the model cite numbered evidence it was given, quoted exactly |
| Evidence IDs `E1..En` | Pieces of the scanner's own evidence for one finding |
| Knowledge IDs `K1..Kn` | Retrieved reference text about the vulnerability class; never evidence about the target |
| Citation checker | Code that confirms every cited ID exists and every quotation matches the evidence |
| Five levels | Confirmed, Likely, Potential, Needs Manual Verification, False Positive, set by code |
| Pre-registration | Writing the hypotheses and scoring rules down, with hashes, before running the evaluation |
| McNemar test | A paired test of whether two systems are right on different items more often than chance |
| Lab | Deliberately vulnerable applications run locally for testing (Juice Shop, DVWA, OWASP Benchmark) |
