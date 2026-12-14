<p align="center"><img src="src/triage/web/static/logo.svg" width="80" alt="TriageLens logo"></p>

<h1 align="center">TriageLens</h1>

<p align="center"><b>Sort real vulnerabilities from false alarms, with a local AI that has to show its evidence, and a person who makes the final call.</b></p>

<p align="center">
Python 3.11+ · Flask · SQLite · OWASP ZAP 2.17 · local LLM (llama.cpp) · Docker lab · MIT licence
</p>

<p align="center"><a href="https://github.com/csidhant/The-TriageLens/actions/workflows/ci.yml"><img src="https://github.com/csidhant/The-TriageLens/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

<p align="center">By <b>Sidhant Chaurasiya</b> · University project, UWE Bristol</p>

<p align="center"><img src="docs/img/detection-headline.svg" alt="Detection run 1: recall 44.0%, precision 91.7%, false-positive rate 3.8%, accuracy 70.6%, F1 59.5%"></p>

<p align="center"><a href="docs/BENCHMARK_RESULTS.md"><b>Benchmark results and run details →</b></a> · <a href="#8-start-it-and-run-your-first-triage">Quick start</a> · <a href="#3-how-it-works">How it works</a></p>

---

## Contents

1. [What is TriageLens?](#1-what-is-triagelens)
2. [The problem it solves](#2-the-problem-it-solves)
3. [How it works](#3-how-it-works)
4. [What it can and cannot scan](#4-what-it-can-and-cannot-scan)
5. [Features](#5-features)
6. [What you need](#6-what-you-need)
7. [Install in one command](#7-install-in-one-command)
8. [Start it and run your first triage](#8-start-it-and-run-your-first-triage)
9. [Using the dashboard](#9-using-the-dashboard)
10. [Command-line reference](#10-command-line-reference)
11. [Troubleshooting](#11-troubleshooting)
12. [Results so far](#12-results-so-far)
13. [Security](#13-security)
14. [Project layout](#14-project-layout)
15. [Tests](#15-tests)
16. [Documentation](#16-documentation)
17. [Legal and ethical use](#17-legal-and-ethical-use)
18. [Licence](#18-licence)

---

## 1. What is TriageLens?

TriageLens is a **security triage workspace** that runs on your own machine. It:

1. **scans** deliberately vulnerable practice web apps in a local lab, and sites an administrator has authorised, with OWASP ZAP and its own checks, or **imports** reports from ZAP and Burp Suite;
2. collects every finding with its **evidence** (the HTTP request, the response, the exact text that triggered the alert);
3. asks a **local AI model** to judge each finding, giving it the evidence plus trusted references from OWASP and MITRE CWE, and requiring it to **quote the evidence word for word**;
4. **checks** every quote and citation automatically, then puts the finding in one of five classes using fixed rules in code;
5. leaves the **final decision to a person**: only a person, or an automatic verifier that re-tests the finding, can mark it *Confirmed*.

It began as a university research project (UWE Bristol) that measured whether grounding an AI in evidence makes its security judgements more trustworthy. That study is kept **frozen** in this repository. TriageLens then grew into a full dashboard around it.

## 2. The problem it solves

Automated scanners such as OWASP ZAP and Burp Suite report many *possible* problems, and a large share are **false positives**: the scanner thinks something is wrong, but it is not. A penetration tester has to check every finding by hand. This step, **triage**, is slow and repetitive, and on a large report real issues can get lost among false alarms.

It is tempting to paste findings into an AI chatbot. That causes three problems:

| Problem | How TriageLens handles it |
|---|---|
| **Data leaves your machine.** Scan results contain URLs, cookies and tokens. | The model runs locally (llama.cpp on your own PC). The code refuses any model address that is not local or on a private host-only network. |
| **The AI makes things up** and sounds confident. | Evidence is numbered (E1, E2, ...). The AI must cite and quote it exactly, and a checker rejects invented IDs and misquotes. |
| **The AI's word becomes the verdict.** | The class comes from fixed rules in code. *Confirmed* can only come from a person or from a deterministic re-test, never from the AI. |

## 3. How it works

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

**Where everything runs.** The AI model runs on your Windows PC (with its GPU). Everything else runs inside a Kali Linux virtual machine. The two talk only over a private host-only network.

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

### The five classes

| Class | Meaning | Who can set it |
|---|---|---|
| **Confirmed** | Proven real | Only the automatic verifier or a person. Never the AI. |
| **Likely** | Probably real; strong evidence | AI suggestion (advisory) |
| **Potential** | Possible, but the evidence is weak | AI suggestion (advisory) |
| **Needs Manual Verification** | A person must test it | The AI, or a category that always needs a person |
| **False Positive** | Probably a false alarm | AI suggestion (advisory) |

## 4. What it can and cannot scan

**It scans the practice apps in your own lab, plus addresses an administrator authorises.** It cannot be pointed at an arbitrary website. For practice on a real server, an admin can add one of [Invicti's public test sites](http://testinvicti.com/) from a list on the Targets page.

| Lab app | Address | What it is |
|---|---|---|
| OWASP Juice Shop | `http://127.0.0.1:3000` | A web shop full of deliberate security holes |
| DVWA | `http://127.0.0.1:4280` | "Damn Vulnerable Web Application" |
| OWASP Benchmark 1.2 | `https://127.0.0.1:8443` | A test suite with known answers, used to measure accuracy |

Every scan target must pass the **scan guard**:
- it must be on the lab allowlist (`TRIAGE_LAB_ALLOWLIST` in `kali.env`) **or** in the **authorised scope**: an address an administrator added on the Targets page (your own VM, a 192.168.x.x machine), with a written record of who authorised it;
- it must resolve to this machine or a private address. Cloud-metadata, multicast and reserved addresses are always refused. A public internet address is allowed only when the administrator ticked "public address, written permission" for that scope entry;
- the address is pinned for the whole scan, so a DNS change mid-scan stops it (DNS rebinding);
- an administrator must approve it on the Targets page. Lab addresses are approved at once, and so is an address an administrator adds to the scope.

You can type `127.0.0.1:3000` with or without `http://`.

> **Why so strict?** Scanning a system without its owner's permission is a crime in most countries (in the UK, the Computer Misuse Act 1990). TriageLens refuses any address nobody has authorised, and records who authorised the rest.

## 5. Features

**Scanning (the lab and authorised addresses)**
- Six scan types:
  - **Quick:** crawl and look, no attacks;
  - **Full:** adds ZAP's active attack rules;
  - **Choose checks:** one to eight categories, such as SQL injection;
  - **AI-Assisted:** a Quick scan, then the AI proposes follow-up scans, and an admin approves each one;
  - **Standard / compliance:** OWASP Top 10 (2025 and 2021), OWASP API Top 10 2023, CWE Top 25 2024, PCI DSS 4.0.1, NIST SP 800-53 Rev. 5, OWASP ASVS 4.0.3, ISO/IEC 27001:2022 Annex A, OWASP WSTG 4.2. Each runs the checks its items map to (`src/triage/standards.yaml`), and the scan gets a compliance view grouped by item. It is a **mapping, not a certification**: items are "issues found", "no issues found", "not tested" or "manual testing".
- **Authenticated scans:** HTML login form (with anti-CSRF token and extra fields), JSON login API, HTTP Basic, or a session header or cookie copied from a browser. The password or token is encrypted (Fernet, key derived from the secrets file), used only while the scan runs, then deleted, and removed from all evidence and reports.
- **Repeat scans:** daily, weekly or every 30 days, on an approved target. Each run goes through the same checks as a manual scan.
- **Exclude paths** (for example `/admin`) from a scan.
- **Technology detection** (server, language, framework, CMS and JavaScript library versions) from responses the scan already received, with no extra requests.
- **Trend chart** of findings per severity across the scans of a target.
- 23 vulnerability categories mapped to real ZAP 2.17 rule IDs, CWE and the OWASP testing guide.
- Safety limits: one scan at a time, per-user hourly and daily quotas, a cool-down, time limits per phase, a request delay, and a **free-memory guard** that refuses heavy scans when the machine is low on RAM.
- **Issues view:** repeated findings grouped into one issue, with a severity filter.
- **Coverage warning** when the crawler found very few pages, so a short result is not mistaken for a safe site.
- Scan history with search, filters, paging and "compare with the previous scan".

**Triage**
- AI analysis with the local model:
  - every answer is checked for real citations and exact quotes;
  - each finding shows three separate layers: scanner evidence, AI opinion (*AI, not verified*) and human verification.
- An automatic verifier re-tests some findings, such as missing security headers, with one request to the target.
- Manual verification records who decided, when, and the note they wrote.
- **Prompt-injection warning:** if the target's response contains text aimed at an AI ("ignore your instructions…"), the finding is flagged so nobody trusts a class the page may have steered.
- Reports to download: **executive summary PDF**, **technical report PDF**, **compliance report** per standard (PDF, CSV, JSON), **retest report** comparing two scans (new, fixed, still open; PDF or CSV), findings CSV, the technical report as HTML, Markdown or JSON, and **SARIF 2.1.0** for GitHub code scanning, DefectDojo or the VS Code SARIF viewer. PDFs are written by TriageLens's own small PDF writer (`pdfdoc.py`), with no extra dependency.

**Compare and measure**
- Import ZAP and Burp reports and compare scanners on one severity scale, with weighted matching.
- Detection accuracy against the OWASP Benchmark's own answer key, with the rules registered before the run, and **95% confidence intervals** on every rate.
- The frozen research study (conditions A, B, C and D) can be browsed read-only.

**Knowledge base**
- 876 records from MITRE CWE and CAPEC, the OWASP WSTG, Cheat Sheets and Top 10:2025, and NVD:
  - each record keeps its source, URL and licence;
  - the collection is frozen by hash;
  - payload-like text is screened out;
  - lab-specific hints are excluded, so the AI cannot "see the answers".

**Accounts and security**
- Administrator and user roles. Users see only their own work; anyone else's record gives "not found".
- Mandatory multi-factor sign-in (authenticator app), with MFA secrets encrypted in the database.
- CSRF tokens on every form, a strict Content-Security-Policy and no JavaScript at all.
- Secrets stored outside the project.
- Audit log and a structured JSON log, with secrets redacted.
- **CI** on every push: tests on Python 3.11–3.13, Bandit, pip-audit and the repository secret check.

**Easy to run**
- `./scripts/setup.sh` installs and configures everything. It is safe to run again.
- `make doctor` (or the **System health** page) checks the whole setup and tells you the exact fix for each problem.
- Light and dark themes. The layout works on a phone, and keyboard users get a skip link and visible focus.

## 6. What you need

| Item | Minimum | Recommended |
|---|---|---|
| Kali Linux VM (or another Debian-based Linux) | 8 GB RAM, 2 CPU cores, 20 GB free disk | **12 GB RAM**, 4 cores |
| Python | 3.11 | 3.12 or newer |
| Docker with the compose plugin | for the lab | |
| A local model server | llama.cpp `llama-server` (or LM Studio or Ollama) serving an OpenAI-compatible API | qwen3.5-9b on a GPU |

Notes:
- Give the VM **no more than half** of your PC's RAM and CPU cores. The PC also has to run Windows and the model.
- Heavy (Full) scans use 2 to 3 GB on top of the lab. Close VS Code or Burp while scanning if RAM is tight.
- Without the model, everything works **except AI analysis**. Without Docker, there is no lab, so no scans, but uploads, comparison and the study pages still work.

Setting up the model server on Windows and the host-only network is explained step by step in [docs/KALI_SETUP.md](docs/KALI_SETUP.md).

## 7. Install in one command

```bash
git clone https://github.com/csidhant/The-TriageLens.git csp-triage
cd csp-triage
./scripts/setup.sh
```

`setup.sh` does six things, and it keeps whatever already exists:

1. checks Python 3.11+ and `python3-venv`;
2. creates `.venv` and installs TriageLens;
3. creates `kali.env` from `kali.env.example` and asks for your model server address. This file holds settings only, never secrets;
4. creates the secrets file `~/.config/triagelens/secrets.env` (mode 600, outside the project) with fresh random keys;
5. asks for the first administrator's name and password;
6. runs `triage doctor` and shows anything still to fix.

If you need Docker:

```bash
sudo apt install docker.io docker-compose-plugin
sudo usermod -aG docker $USER      # then log out and in again
```

## 8. Start it and run your first triage

```bash
./scripts/Start_TriageLens.sh       # or: make start
```

This starts the Juice Shop lab and the ZAP daemon, checks the model (it only warns if the model is offline), then opens **http://127.0.0.1:8000**.

Your first triage:

1. **Sign in.** On the first sign-in you scan a QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, ...) and enter the 6-digit code.
2. **Look at the top bar.** *Scanner: ready* means scans can start. *AI model: ready* is needed only for AI analysis.
3. Go to **Targets** and add Juice Shop (`http://127.0.0.1:3000/`). Lab addresses are approved at once.
4. Press **New scan**, keep **Quick scan**, tick the permission box and press **Start scan**. It takes a few minutes and sends no attacks.
5. When it finishes, open the **Issues** tab. Each issue opens to show every place it was found.
6. On the **AI analysis** tab, ask the AI for a second opinion. Its answer is marked *AI, not verified*.
7. Open a finding and decide under **Is it real?**, with a short note on what you checked.
8. Press **PDF report**, or pick another format on the **Reports** tab.

The **Dashboard** shows these steps as a checklist until you have made your first decision. **How it works** in the sidebar explains everything in plain words.

## 9. Using the dashboard

![Dashboard: targets, severities and the findings waiting for a decision](docs/img/ui-dashboard.png)

<details><summary>More screenshots</summary>

![New scan: choose a target, a depth or a security standard](docs/img/ui-new-scan.png)

![Issues of one scan, grouped and filtered by severity](docs/img/ui-issues.png)

</details>

| Page | What it is for |
|---|---|
| **Dashboard** | Your targets and findings at a glance, plus the findings waiting for a human decision |
| **New scan** | Choose a target, then a depth (Quick, Full, chosen checks, AI-assisted) or a security standard. Login, repeat and skipped pages are optional |
| **Scans** | Every scan with its status and severities; search and filter. A scan opens with tabs: Overview, Issues, AI analysis, Reports, Technologies, Details and log |
| **Targets** | The sites you may scan, each with its last result. Admins add sites, pick a public practice site and approve requests |
| **Imported reports** | Import a ZAP (JSON or XML) or Burp (XML) report |
| **Compare scans** | Compare two scans or reports: what each found, what both found |
| **Administration** (admins only) | Users and roles, audit log, scan limits (including the free-memory limit), **System health** |
| **Research · frozen** | The study behind the tool, read-only: study overview and findings, **Detection accuracy** (how many real bugs were found on the OWASP Benchmark), Triage accuracy and summary, knowledge base |
| **Your name** (top right) | Account, password, MFA status, **theme** (system, light or dark) |

## 10. Command-line reference

<details><summary>Show all commands</summary>

Load the settings first in each new terminal: `source kali.env` (the `make` targets do this for you).

| Command | What it does |
|---|---|
| `make setup` | One-time install (same as `./scripts/setup.sh`) |
| `make start` | Lab, ZAP and dashboard |
| `make doctor` / `triage doctor` | Health check with fixes (`--offline` skips the network checks) |
| `make lab-up` / `lab-down` | Juice Shop on 127.0.0.1:3000 |
| `make dvwa-up` / `dvwa-down` | DVWA on 127.0.0.1:4280 (first time: open `/setup.php` and create the database) |
| `make bench-up` / `bench-down` | OWASP Benchmark on 127.0.0.1:8443 |
| `make zap-up` / `zap-down` | ZAP daemon API on 127.0.0.1:8090 |
| `python -m triage.web add-user NAME [--admin]` | Create an account |
| `python -m triage.web list-users` / `unlock NAME` / `reset-mfa NAME` | Manage accounts |
| `triage secrets-init` | Create or complete the secrets file (keeps existing values) |
| `triage db-versions` | Show the applied database migrations |
| `triage check-llm` | Check that the model server answers |
| `triage kb-search "sql injection"` | Search the knowledge base |
| `./scripts/check_before_push.sh` | Before `git push`: no secrets, personal databases or huge files |

The study commands (`import-zap`, `evaluate`, `results`, `rag-analyse`, `eval-detect`, ...) are listed by `triage --help` and described in [docs/PROJECT_USER_GUIDE.md](docs/PROJECT_USER_GUIDE.md).

</details>

## 11. Troubleshooting

Run **`make doctor`** first. It names the problem and the fix.

| Symptom | Cause and fix |
|---|---|
| The VM **freezes during a Full scan** | Not enough RAM. The AJAX spider is now limited to one browser (ZAP's default was one per CPU core). Close VS Code and Burp, stop lab apps you are not scanning, or give the VM 12 GB. Heavy scans are refused when free memory is below the limit on *Admin → Scan settings* (default 1024 MB). |
| `not on the lab allowlist` | The target is neither a lab app nor in the authorised scope. If you have permission to test it, an admin adds it on the **Targets** page; a public address also needs the written-permission tick. |
| `not enough free memory` | Close other programs, or run a Quick scan instead. |
| Top bar says **Scanner: offline** | `make zap-up` (wait about 30 s). |
| Top bar says **AI model: offline** | Start `llama-server` on Windows, then check `TRIAGE_LLM_URL` in `kali.env` and the Windows firewall. Everything except AI analysis still works. |
| `no admin yet` when starting | `python -m triage.web add-user admin --admin` |
| Locked out after wrong codes | Wait 15 minutes, or `python -m triage.web unlock NAME` |
| Lost the authenticator phone | An admin uses *Reset MFA* on the Users page, or `python -m triage.web reset-mfa NAME` |
| Lost the secrets file | Run `triage secrets-init` for new keys; users must enrol MFA again. Keep a private backup of the file. |
| `This dashboard only answers on 127.0.0.1 or localhost` | Open `http://127.0.0.1:8000` rather than another host name |

## 12. Results so far

All numbers come from stored runs. Nothing is estimated.

| Study | Result |
|---|---|
| **v1 study:** 50 hand-labelled Juice Shop findings, conditions B (plain prompt) and C (evidence-grounded) | Grounding cut unsupported claims from **46.9% to 17.4%** (Wilcoxon p < 0.001). Accuracy did not improve (B 24.0%, C 30.0%; McNemar p = 0.664): the grounded model still called 30 of 35 false positives genuine. |
| **Condition D:** retrieval plus a structured prompt, same 50 findings | 50 valid answers: Likely 2, Potential 31, Needs Manual Verification 17. **No accuracy yet**: the answers still need to be read by hand. |
| **Detection accuracy:** OWASP Benchmark 1.2, 200 items, pre-registered | ZAP, the framework, and the framework with AI scored the same: recall 44.0%, precision 91.7%, false-positive rate 3.8%. The AI filter removed no findings (McNemar p = 1.0). |

<p>
<img src="docs/img/detection-confusion.svg" width="45%" alt="Confusion matrix: 44 found, 56 missed, 4 false alarms, 100 left alone">
<img src="docs/img/detection-by-category.svg" width="53%" alt="Per category: command injection 12 of 20 found, path traversal 0, insecure cookie 20, SQL injection 0, cross-site scripting 12">
</p>

ZAP found every insecure cookie, about half of the command-injection and XSS cases, and **none** of the path-traversal or SQL-injection cases. Full run details, every chart and how to repeat the run: **[docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md)**. In the dashboard: **Detection accuracy** in the sidebar.

What this means in short: the AI is useful for **explaining and sorting** findings for a person, but on its own it is **not reliable enough to decide**. That is why TriageLens keeps a human in the loop.

## 13. Security

TriageLens was reviewed for security before release. The full report, [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), covers the threat model, 18 fixed findings, the static-analysis triage, the dependency audit and the remaining risks. In short:

<details><summary>Show the security controls</summary>

- **Local only.**
  - The dashboard listens on 127.0.0.1 and answers only to the host names `127.0.0.1` and `localhost`.
  - The model and the ZAP API must be local.
  - Lab containers bind to 127.0.0.1.
- **Scope:** only the lab and addresses an administrator authorised in writing; private addresses unless marked public; DNS pinned per scan.
- **Accounts:**
  - scrypt passwords and mandatory TOTP MFA, with MFA secrets encrypted at rest;
  - lockout after 5 failures;
  - 30-minute idle and 8-hour absolute session limits.
- **Browser:**
  - no JavaScript, with a strict CSP (`default-src 'none'`);
  - CSRF tokens on every form;
  - frames blocked, and cross-origin isolation headers.
- **Input:**
  - every form field, query and upload passes one pydantic validation layer;
  - uploaded XML is refused if it declares entities;
  - size and count caps apply.
- **Secrets:**
  - kept in `~/.config/triagelens/secrets.env` (mode 600, refused if others can read it);
  - never logged;
  - the ZAP key travels in a header, not the URL.
- **AI safety:**
  - the model has no tools and never touches targets;
  - it cannot set *Confirmed*, which a database constraint also enforces.

</details>

Found a problem? See [SECURITY.md](SECURITY.md).

## 14. Project layout

<details><summary>Show folders and key modules</summary>

| Path | Contents |
|---|---|
| `src/triage/` | The Python package. Key modules are listed below |
| `src/triage/web/` | The dashboard: routes, `forms.py` (input layer), `auth.py`, templates, `static/app.css` |
| `src/triage/engines/` | ZAP engine and built-in checks |
| `src/triage/evalv2/` | Detection accuracy: frozen ground truth, pre-registered rules, metrics |
| `src/triage/migrations/` | Numbered SQL migrations for each database |
| `tests/` | 424 automated tests |
| `data/` | Frozen study data, knowledge base, Benchmark ground truth, evaluation database |
| `results/`, `scoring/` | Frozen v1 results and blind-scoring material |
| `lab/` | Docker lab (Juice Shop, DVWA, OWASP Benchmark, ZAP) and scan plans |
| `scripts/` | `setup.sh`, `Start_TriageLens.sh`, `check_before_push.sh` and helpers |
| `docs/` | All documentation (index: [docs/README.md](docs/README.md)) |

Key modules:

| Module | Job |
|---|---|
| `scanguard.py`, `safety.py` | Decide what may be scanned and which model may be used |
| `scans.py`, `scancats.py`, `categories.yaml` | Scan jobs, limits, profiles, the 23 categories |
| `zapapi.py` | Local ZAP client |
| `kb.py`, `rag.py`, `analysis.py`, `checker.py` | Knowledge base, retrieval, AI analysis, evidence checker |
| `levels.py`, `verify.py`, `findingtriage.py` | Five classes, deterministic verifier, analysis of scan findings |
| `compare.py`, `normalise.py`, `accuracy.py` | Scanner comparison and triage accuracy |
| `scanauth.py`, `standards.py`, `reportpdf.py` | Scan logins, security-standard mapping, PDF reports |
| `issues.py`, `practice.py` | Findings grouped into issues; the list of public practice sites |
| `doctor.py`, `sysinfo.py` | Health check and machine resources |
| `secretstore.py`, `logs.py`, `migrate.py` | Secrets, structured log, migrations |

The full code map and every route are in [ARCHITECTURE.md](ARCHITECTURE.md).

</details>

## 15. Tests

```bash
. .venv/bin/activate
python -m pytest -q                   # 424 passed (2026-12-14)
python -m pytest -q --cov=triage      # line coverage
./scripts/check_before_push.sh        # before publishing
```

The tests use fake ZAP and fake model servers and temporary databases, so they never scan anything and never touch your real data. Mutation checks confirm that the key protections are tested: removing the owner filter, the host check, the memory guard or log redaction makes tests fail.

## 16. Documentation

| Document | For |
|---|---|
| [docs/PROJECT_EXPLAINED.md](docs/PROJECT_EXPLAINED.md) | The whole project in one place: research question, study, modules, results, limits, glossary |
| [docs/KALI_SETUP.md](docs/KALI_SETUP.md) | Step-by-step machine setup, including the Windows model server and host-only network |
| [docs/PROJECT_USER_GUIDE.md](docs/PROJECT_USER_GUIDE.md) | Every page and command in detail |
| [docs/web_dashboard.md](docs/web_dashboard.md) | Dashboard operation and its controls |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Diagrams, storage, code map, routes, design rules |
| [SECURITY.md](SECURITY.md), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Security controls and the full review |
| [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md) | The detection run: charts, settings, per-category results, how to repeat it |

## 17. Legal and ethical use

TriageLens is for **education and authorised security testing** of systems you own or have written permission to test. The code refuses targets that are neither in the lab nor authorised by an administrator, but you remain responsible for how you use it. Do not reuse the lab's throwaway passwords or tokens anywhere else.

## 18. Licence

The project's own code and documentation are released under the **[MIT licence](LICENSE)**, © 2026 Sidhant Chaurasiya.

Third-party material keeps its own licence (details in [LICENSE](LICENSE) and [docs/KB_SOURCES.md](docs/KB_SOURCES.md)):
- OWASP Benchmark files: GPL-2.0;
- OWASP Cheat Sheets, WSTG and Top 10 text: CC BY-SA 4.0;
- MITRE CWE and CAPEC: MITRE terms of use;
- NVD data: public domain;
- the Inter typeface: SIL Open Font License 1.1 (`src/triage/web/static/fonts/OFL.txt`).

The lab applications are pulled as Docker images under their own projects' licences.
