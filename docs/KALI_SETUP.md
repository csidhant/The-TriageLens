# Running everything on Kali, with the model on Windows

For the current feature guide and one-click workflow, start with
[PROJECT_USER_GUIDE.md](./PROJECT_USER_GUIDE.md). The study dataset is frozen:
do not follow any legacy example below that imports new reports, changes labels,
freezes labels, or runs a new evaluation against `data/register.db`.
Use the dashboard's Uploaded reports page to inspect new reports without
changing the study. Only scan the authorised lab.

**Fastest path.** On Kali, inside the project folder, run `./scripts/setup.sh`. It installs everything, creates
`kali.env` (asking for the model address) and the secrets file, asks for the first admin and runs `triage doctor`.
Then do Step 4 below (the model on Windows) and start with `./scripts/Start_TriageLens.sh`. The rest of this
page explains each part by hand.

**How much RAM and CPU to give the Kali VM.** Give it no more than half of the PC's RAM and CPU cores (the PC
also runs Windows and the model): 8 GB and 4 cores on a 16 GB PC, 12 GB on a 32 GB PC. A Full scan needs 2 to 3 GB
on top of the lab. Close VS Code and Burp while scanning if RAM is tight, and stop lab apps you are not scanning
(`make dvwa-down`, `make bench-down`). TriageLens refuses heavy scans when less than 1 GB is free (admin
setting), and limits ZAP's AJAX spider to one browser: ZAP's default of one browser per CPU core froze an
8-core VM.

This setup uses a Windows laptop (RTX 4050), Kali Linux in a VM, and a
llama.cpp `llama-server` on Windows. The model server uses the host-only
address configured in `kali.env`; Open WebUI and Ollama are alternatives, not
required parts of this setup. On Kali you run the dashboard, optional Juice
Shop lab, ZAP, Burp and the `triage` tool. On Windows you run the model server.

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

Ollama and LM Studio also work as the model server; the current workflow uses the Windows llama.cpp server directly.

Why the model stays on Windows: VirtualBox can't give the VM your GPU. Keep
the llama.cpp process on Windows as configured; the dashboard and lab run in
Kali.

---

## Step 1. Juice Shop on Kali: use Docker, not the source clone

You cloned Juice Shop to `~/juice-shop`. You can keep it as reference, but run
the lab from this project's Docker setup, for three reasons:

1. **Isolation (NFR2).** From source, `npm start` listens on every network
   interface of the VM, and Juice Shop can reach the internet. The Docker lab
   puts Juice Shop on a network with no route out, reachable only at Kali's
   own `127.0.0.1:3000`.
2. **Reproducibility (NFR3).** The Docker image is pinned (`v20.3.0`), so you can
   rebuild the same lab with one command. A source build depends on your Node
   version and whatever `npm install` fetched that day.
3. **ZAP.** The ZAP container sits on the same internal network and scans the
   lab by name. The scan plans already target it.

```bash
# once
sudo apt update
sudo apt install -y docker.io docker-compose make python3-venv git
sudo systemctl enable --now docker
sudo usermod -aG docker $USER      # then log out and back in
docker compose version             # must print a version

# copy the project folder into Kali (shared folder, USB or git), then:
cd ~/csp-triage                    # wherever you put it
make lab-up                        # Juice Shop at http://127.0.0.1:3000
```

If `docker compose version` fails but `docker-compose version` works, run
`sudo apt install -y docker-compose-plugin`, or replace `docker compose` with
`docker-compose` at the top of the `Makefile`.

Check the isolation once (screenshot this for the report):
```bash
docker run --rm --network csp-lab_labnet alpine:3.20 wget -q -T 5 -O- https://example.com \
  && echo "NOT ISOLATED" || echo "isolated: no route out"
```

**If you must run from source instead** (for example Docker won't install), do this
and say so in the report:
```bash
cd ~/juice-shop && git describe --tags     # record this version in lab/VERSIONS.md
npm install && npm start                   # needs the Node version in package.json "engines"
sudo ufw default deny incoming && sudo ufw enable   # nothing outside the VM can reach :3000
```
ZAP then runs natively (`sudo apt install zaproxy`) against `127.0.0.1:3000`:
```bash
sed "s#juice-shop:3000#127.0.0.1:3000#g; s#/zap/wrk#$PWD/lab/reports#" lab/plans/baseline.yaml > /tmp/baseline-local.yaml
zaproxy -cmd -autorun /tmp/baseline-local.yaml
```
Also set `TRIAGE_LAB_ALLOWLIST=127.0.0.1:3000,localhost:3000`.

## Step 2. Scans and Burp on Kali

Use `make` on Kali; `lab.ps1` is only for Windows.

| Windows (`lab.ps1`) | Kali |
|---|---|
| `.\lab.ps1 up` | `make lab-up` |
| `.\lab.ps1 down` | `make lab-down` |
| `.\lab.ps1 scan-baseline` | `make scan-baseline` |
| `.\lab.ps1 scan-full` | `make scan-full` |
| `.\lab.ps1 versions` | `make versions` |
| `pytest` | `make test` |

If ZAP can't write its report: `chmod 777 lab/reports`.

Burp: open Burp's built-in browser inside Kali and go to `http://127.0.0.1:3000`.

## Step 3. Install the tool on Kali

```bash
cd ~/csp-triage
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest                          # last recorded full-suite result: 383 passed
cp kali.env.example kali.env    # then edit it in Step 4 (it holds no secrets)
triage secrets-init             # creates ~/.config/triagelens/secrets.env (mode 600)
```

## Step 4. Connect Kali to the model on Windows

### 4a. Find out what is serving the model

(You use llama.cpp, so you can skip to the llama.cpp part of 4b.)

Open WebUI is only the chat page; something behind it runs the model. On
Windows, in PowerShell:
```powershell
ollama list
```
- **If the model is listed**, it's Ollama. Copy the NAME column exactly (for example
  something like `hf.co/<user>/<repo>:Q4_K_M`). That exact text is your `--model`.
- **If it isn't listed**, check Open WebUI → Admin Panel → Settings → Connections.
  If it points at port 1234, it's LM Studio; if it points at llama.cpp, it's that. Use
  `TRIAGE_LLM_API=openai` and the matching port below.

### 4b. Reach it from the VM without exposing it to your network

**First try (VirtualBox, NAT adapter, the default):** VirtualBox maps `10.0.2.2`
inside the VM to Windows' own `127.0.0.1`. So Ollama can stay on loopback, the
strongest form of NFR1. In Kali:
```bash
curl -s http://10.0.2.2:11434/api/tags | head -c 300
```
If you see JSON listing your model, keep the defaults in `kali.env.example`.

**If that fails (host-only adapter, or VMware):** Ollama has to listen on the
host-only adapter's address, and only there.
1. On Windows run `ipconfig` and find the "VirtualBox Host-Only" adapter's IPv4
   (usually `192.168.56.1`).
2. In PowerShell: `setx OLLAMA_HOST 192.168.56.1:11434`, then quit Ollama from
   the system tray and start it again.
3. Point Open WebUI at `http://192.168.56.1:11434` (Settings → Connections),
   because Ollama is no longer on 127.0.0.1.
4. Check with `netstat -ano | findstr 11434`. It must show `192.168.56.1:11434`,
   never `0.0.0.0:11434`. Screenshot this for NFR1.
5. In `kali.env` set the URL and `TRIAGE_LLM_HOSTONLY` to `192.168.56.1`.

Never set `OLLAMA_HOST=0.0.0.0`. That would expose the model, and the evidence
you send it, to everyone on your Wi-Fi.

**llama.cpp:** the tool talks to `llama-server`'s OpenAI-compatible API.

1. Start the server on Windows, bound to loopback only, on a port Open WebUI isn't using:
   ```powershell
   llama-server -m C:\path\to\your-model.gguf --host 127.0.0.1 --port 8081 `
     -ngl 99 -c 8192 -np 1 --jinja --reasoning-budget 0
   ```
   - `--host 127.0.0.1`: never `0.0.0.0`; that is what keeps NFR1 true.
   - `-ngl 99`: put every layer on the RTX 4050. The startup log should say all
     layers were offloaded to CUDA. If it runs out of memory, lower `-ngl` or use a
     smaller quantisation, and record what you used.
   - `-c 8192 -np 1`: one request at a time with an 8k context. The tool's prompts are
     well under that, and one slot keeps runs repeatable.
   - `--jinja`: use the model's own chat template, which Qwen models need for the system prompt.
   - `--reasoning-budget 0`: turns Qwen's "thinking" off. `TRIAGE_THINK=off` adds `/no_think` as well.
   If Open WebUI needs it too, add `http://127.0.0.1:8081/v1` as an OpenAI connection in
   Open WebUI's settings, so both use the same server.
2. Record the model file for reproducibility (llama.cpp reports no digest):
   ```powershell
   Get-FileHash C:\path\to\your-model.gguf -Algorithm SHA256
   llama-server --version
   ```
   Put both in `lab/VERSIONS.md`, with the model's download URL and quantisation.
3. In Kali, set this in `kali.env`:
   ```bash
   export TRIAGE_LLM_API=openai
   export TRIAGE_LLM_URL=http://10.0.2.2:8081
   export TRIAGE_LLM_HOSTONLY=10.0.2.2
   export TRIAGE_THINK=off
   export TRIAGE_MODEL_DIGEST=sha256:<the hash from Get-FileHash, lower case>
   ```
   then check it: `curl -s http://10.0.2.2:8081/v1/models`. If `10.0.2.2` doesn't answer
   (host-only adapter), start llama-server with `--host 192.168.56.1` instead and use that
   address in both variables.
4. `triage check-llm` prints the model id the server reports. Use that id with `--model`.
   llama-server serves one model, so the id is only a label in your logs, and the
   digest above is what identifies the model.
5. If the server rejects the JSON-schema request, set `export TRIAGE_JSON_FORMAT=object`.

**Your Kali-first workflow:** start llama.cpp on Windows using your Windows
model-server batch file, then run `make start` (or
[`./scripts/Start_TriageLens.sh`](../scripts/Start_TriageLens.sh)) from the Kali project
folder. It loads `kali.env`, verifies the local-only model
endpoint, starts the dashboard on Kali at `127.0.0.1:8000`, and opens the
browser when the dashboard is ready. It does not start or copy the model to
Kali. If the file manager asks, choose **Trust and Launch**.

```bash
cd ~/csp-triage
./scripts/Start_TriageLens.sh   # terminal alternative
```

- For the Kali `.sh` launcher, start the Windows model server first and make
  sure `kali.env` contains its correct host-only URL.
- Create an administrator once on Kali if one does not exist:
  `cd /home/kali/csp-triage && source .venv/bin/activate && python -m triage.web add-user YOUR_NAME --admin`.

The Windows-only [`scripts/Start_TriageLens.bat`](../scripts/Start_TriageLens.bat)
is an alternative if you want to launch both machines from Windows via SSH. Do
not run that `.bat` from Kali. It requires the Windows OpenSSH client to have
key-based access to Kali, uses private host-only IPs, and opens an SSH tunnel
for the dashboard. It preserves the `qwen3.5-9b` alias, GPU offload,
8192-token context and API port 8080, and reuses a responding model server.

Only use `192.168.227.1` if it is actually the Windows host-only adapter
address. The script checks that the address belongs to a Windows adapter; it
cannot determine whether your network is isolated. Do not bind this service to
a normal Wi-Fi/LAN address or `0.0.0.0`. Restrict the Windows Firewall inbound
rule for TCP 8080 to the Kali VM's IP. From Kali, verify reachability:

```bash
curl --fail --silent http://192.168.227.1:8080/v1/models
```

In `kali.env`, use the matching settings (already shown in `kali.env.example`):

```bash
export TRIAGE_LLM_API=openai
export TRIAGE_LLM_URL=http://192.168.227.1:8080
export TRIAGE_LLM_HOSTONLY=192.168.227.1
export TRIAGE_MODEL=qwen3.5-9b
export TRIAGE_THINK=off
export TRIAGE_NUM_CTX=8192
```

`TRIAGE_LLM_HOSTONLY` is an explicit privacy opt-in: it allows the dashboard
client to send finding text to that one host. The Kali `.sh` launcher reads
these settings from `kali.env`. For manual startup, configure them in
`kali.env`, run `triage check-llm`, then start the dashboard as described in
`docs/web_dashboard.md`.

**LM Studio instead of Ollama:** in `kali.env` set `TRIAGE_LLM_API=openai` and
`TRIAGE_LLM_URL=http://10.0.2.2:1234`. Keep LM Studio's "serve on local network"
OFF, so it stays on 127.0.0.1. Record the `.gguf` file's SHA-256
(`Get-FileHash <file>.gguf` in PowerShell) as `TRIAGE_MODEL_DIGEST`, because LM
Studio doesn't report one.

### 4c. Check the model and start the dashboard

```bash
source kali.env
triage check-llm               # lists models; copy the name exactly
./scripts/Start_TriageLens.sh  # Kali dashboard launcher; model server must already be running
```

Remember `source kali.env` in every new terminal before running `triage`.

**Secrets.** The Flask session key, the MFA encryption key, the ZAP API key and the DVWA lab
database password live in `~/.config/triagelens/secrets.env`, outside the project (`kali.env`
sources it). `triage secrets-init` creates missing values and keeps existing ones; the
launcher runs it on first start. Keep a private backup of this file. ZAP receives its key in
the `X-ZAP-API-Key` header, never in the URL.

---

## Step 5. About the "Uncensored / Aggressive" model: talk to your supervisor first

You can use it, but it is a weaker choice for the main model of a research
experiment. Expect the examiner to ask about it. The issues:

1. **It's not what the proposal says.** Section 7.3 says the model is chosen in
   the Week 1 pilot by speed and valid-JSON rate, from open-weight models. A
   community fine-tune chosen before the pilot looks like it was picked for
   another reason.
2. **Reproducibility.** A community upload can be changed or deleted, and its
   training data and method are undocumented. Someone repeating your study may
   not be able to get the same file. If you use it, record the exact source URL,
   file name, quantisation and SHA-256 / Ollama digest in `lab/VERSIONS.md`, and
   keep a copy of the file.
3. **It may bias the results you're measuring.** "Uncensored" (safety refusals
   removed) and "aggressive" tunes are known to change behaviour beyond
   refusals: they tend to be more confident and readier to say "yes, this is
   exploitable". That's exactly what H1 (unsupported claims) and SQ1 (false
   positive detection) measure. Your findings would then describe this fine-tune,
   not "a local LLM", and the threat-to-validity section has to say so.
4. **There's little need for it.** Triage reads stored evidence and explains it.
   It doesn't write exploits. A standard instruct model rarely refuses that.
   You can show this by measuring the refusal rate in the pilot.
5. **Ethics framing.** In a project that may count as security-sensitive
   research, "I chose a model with safety training removed" needs a stated
   reason on the ethics form. "It's the standard released model" needs none.

**Recommendation:** pilot the official base model (the standard Qwen instruct
release of the same size, from the Ollama library) **and** this fine-tune with
the written decision rule, plus one extra column: how many of the 10 pilot
findings each model refused or hedged. Use the official model as the main model
unless it fails the rule. Then run the fine-tune as the second model (FR10).
"Does removing safety tuning change grounded triage?" is a good discussion point and
costs you nothing extra. Whatever you choose, write the reason in the project log
before the pilot, and agree it with Santosh Sarma.
