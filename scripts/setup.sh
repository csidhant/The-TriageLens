#!/usr/bin/env bash
# One-command first-time setup of TriageLens on Kali (or any Debian-based Linux).
#   ./scripts/setup.sh            install, configure, create the first admin, check everything
# Safe to run again: it keeps what already exists (virtual environment, kali.env, secrets, users).
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"
say()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

say "1/6 Checking Python (3.11 or newer)"
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || die "python3 not found. Install it: sudo apt install python3 python3-venv"
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "Python 3.11 or newer is needed (found $("$PY" -V))"
"$PY" -c 'import venv, ensurepip' 2>/dev/null || die "python3-venv is missing. Install it: sudo apt install python3-venv"
echo "    $("$PY" -V)"

say "2/6 Creating the virtual environment and installing TriageLens"
[[ -x .venv/bin/python ]] || "$PY" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -e ".[dev]"
echo "    installed into $PROJECT_DIR/.venv"
# shellcheck disable=SC1091
source .venv/bin/activate

say "3/6 Settings file kali.env"
if [[ -f kali.env ]]; then
    echo "    kali.env exists; kept as it is"
else
    cp kali.env.example kali.env
    DEFAULT_URL="$(sed -n 's/^export TRIAGE_LLM_URL=//p' kali.env.example)"
    if [[ -t 0 ]]; then
        read -r -p "    Address of your local model server [$DEFAULT_URL]: " URL || true
        URL="${URL:-$DEFAULT_URL}"
        if [[ "$URL" =~ ^https?://([0-9a-zA-Z.:-]+):[0-9]+/?$ ]]; then
            HOST="$(printf '%s' "$URL" | sed -E 's#^https?://([^:/]+).*#\1#')"
            sed -i "s#^export TRIAGE_LLM_URL=.*#export TRIAGE_LLM_URL=${URL%/}#; s#^export TRIAGE_LLM_HOSTONLY=.*#export TRIAGE_LLM_HOSTONLY=$HOST#" kali.env
        else
            warn "not a URL like http://192.168.56.1:8080; kept the default. Edit kali.env later."
        fi
    fi
    echo "    created kali.env (it holds no secrets)"
fi

say "4/6 Secrets file (outside the project, mode 600)"
triage secrets-init >/dev/null
echo "    ${TRIAGE_SECRETS_FILE:-$HOME/.config/triagelens/secrets.env} is ready. Keep a private backup of it."

say "5/6 First administrator"
mkdir -p data
if .venv/bin/python - <<'PY'
import sqlite3, sys
from pathlib import Path
p = Path("data/web_users.db")
if not p.exists():
    sys.exit(1)
c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
try:
    n = c.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
except sqlite3.Error:
    n = 0
sys.exit(0 if n else 1)
PY
then
    echo "    an administrator already exists"
elif [[ -t 0 ]]; then
    read -r -p "    Admin user name [admin]: " ADMIN || true
    python -m triage.web add-user "${ADMIN:-admin}" --admin
else
    warn "no administrator yet. Create one: python -m triage.web add-user admin --admin"
fi

say "6/6 Lab (Docker) and health check"
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    echo "    Docker is running. Pulling the lab images in the background is optional: make lab-up"
else
    warn "Docker is not available: install it for the lab (sudo apt install docker.io docker-compose-plugin; sudo usermod -aG docker \$USER)"
fi
set -a; source kali.env >/dev/null 2>&1 || true; set +a
triage doctor || true

cat <<'DONE'

Setup finished. Next:
  ./scripts/Start_TriageLens.sh     start the lab, ZAP and the dashboard, then open http://127.0.0.1:8000
  make doctor                       check everything again at any time
Sign in with the admin you created; you will set up MFA (an authenticator app) on first sign-in.
DONE
