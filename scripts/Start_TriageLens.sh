#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if [[ ! -x "$PROJECT_DIR/.venv/bin/python" ]]; then
    echo "[ERROR] TriageLens is not installed yet. Run the one-time setup first:" >&2
    echo "  ./scripts/setup.sh" >&2
    exit 1
fi

if [[ ! -f "$PROJECT_DIR/kali.env" ]]; then
    echo "[ERROR] kali.env is missing. Run ./scripts/setup.sh (or: cp kali.env.example kali.env)." >&2
    exit 1
fi

source "$PROJECT_DIR/.venv/bin/activate"
# Secrets live outside the project (Module 10). Create the file on first start; kali.env then loads it.
SECRETS_FILE="${TRIAGE_SECRETS_FILE:-$HOME/.config/triagelens/secrets.env}"
if [[ ! -f "$SECRETS_FILE" ]]; then
    echo "Creating the secrets file $SECRETS_FILE (mode 600)..."
    triage secrets-init >/dev/null
fi
source "$PROJECT_DIR/kali.env"

export TRIAGE_LLM_API="${TRIAGE_LLM_API:-openai}"
export TRIAGE_MODEL="${TRIAGE_MODEL:-qwen3.5-9b}"
export TRIAGE_THINK="${TRIAGE_THINK:-off}"
export TRIAGE_NUM_CTX="${TRIAGE_NUM_CTX:-8192}"

if [[ "${TRIAGE_LLM_API,,}" != "openai" ]]; then
    echo "[ERROR] This launcher expects the OpenAI-compatible llama.cpp API; set TRIAGE_LLM_API=openai in kali.env." >&2
    exit 1
fi

echo "Checking connection to the local model server..."
if ! triage check-llm; then
    # The dashboard works without the model (scans, uploads, comparison, study pages); only AI analysis needs it.
    echo "[WARN] The model server is not reachable, so AI analysis is unavailable until it is." >&2
    echo "       Start llama-server on the Windows host and check TRIAGE_LLM_URL in kali.env. Continuing." >&2
fi
FREE_MB=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
if [[ "${FREE_MB:-0}" -gt 0 && "$FREE_MB" -lt 2048 ]]; then
    echo "[WARN] Only ${FREE_MB} MB of memory is free. Close other programs (VS Code, Burp) before scanning," >&2
    echo "       or give the VM more RAM (8 GB minimum, 12 GB recommended). Heavy scans are refused below 1 GB." >&2
fi

# Lab and ZAP daemon, so scans can be run from the browser with no terminal (Module 2).
# Missing Docker or TRIAGE_ZAP_KEY is a warning: the study pages work without them.
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    echo "Starting the Juice Shop lab..."
    docker compose -f "$PROJECT_DIR/lab/docker-compose.yml" up -d >/dev/null || echo "[WARN] Lab did not start; scans will fail." >&2
    if [[ -n "${TRIAGE_DVWA_DB_PASSWORD:-}" ]]; then
        docker compose -f "$PROJECT_DIR/lab/docker-compose.yml" --profile dvwa up -d dvwa-db dvwa dvwa-gateway >/dev/null \
            || echo "[WARN] DVWA did not start." >&2
    fi
    if [[ -n "${TRIAGE_ZAP_KEY:-}" ]]; then
        echo "Starting the ZAP daemon on 127.0.0.1:8090..."
        docker compose -f "$PROJECT_DIR/lab/docker-compose.yml" --profile daemon up -d zap-daemon >/dev/null \
            || echo "[WARN] ZAP daemon did not start; scans will fail." >&2
    else
        echo "[WARN] TRIAGE_ZAP_KEY is not in the secrets file ($SECRETS_FILE); dashboard scans are unavailable." >&2
    fi
else
    echo "[WARN] Docker is not available; the lab and dashboard scans are unavailable." >&2
fi

"$PROJECT_DIR/.venv/bin/python" -m triage.web serve --host 127.0.0.1 --port 8000 &
DASHBOARD_PID=$!
trap 'kill "$DASHBOARD_PID" 2>/dev/null || true' EXIT

echo "Waiting for the TriageLens dashboard at http://127.0.0.1:8000..."
READY=0
for _ in {1..60}; do
    if ! kill -0 "$DASHBOARD_PID" 2>/dev/null; then
        wait "$DASHBOARD_PID" || exit $?
        echo "[ERROR] Dashboard stopped before it became ready." >&2
        exit 1
    fi
    if "$PROJECT_DIR/.venv/bin/python" -c 'from urllib.request import urlopen; urlopen("http://127.0.0.1:8000/login", timeout=1)' >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [[ "$READY" -ne 1 ]]; then
    echo "[ERROR] Dashboard did not respond within 60 seconds." >&2
    exit 1
fi

echo "TriageLens is ready at http://127.0.0.1:8000"
if command -v xdg-open >/dev/null 2>&1; then
    xdg-open http://127.0.0.1:8000/ >/dev/null 2>&1 &
fi

wait "$DASHBOARD_PID"
