#!/usr/bin/env bash
# Run before every `git push`: stops if a secret, a personal database or a large file would be committed.
# Usage: ./scripts/check_before_push.sh        (checks what `git add -A` would stage)
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
files=$(git ls-files --cached --others --exclude-standard)

# 1. Files that must never be in the repository.
for f in $files; do
  case "$f" in
    kali.env|*.key|*.pem|secrets.env|data/web_users.db|data/scans.db|data/uploads.db|data/logs/*|*.docx|*.pdf|\
    CLAUDE.md|CLAUDE.local.md|AGENTS.md|GEMINI.md|REVIEW_BRIEFING.md|.claude/*|.cursor/*|.codex/*|.mcp.json)
      echo "[FAIL] must not be committed: $f"; fail=1;;
  esac
done

# 2. Secret values from the secrets file (the values are compared, never printed).
SECRETS="${TRIAGE_SECRETS_FILE:-$HOME/.config/triagelens/secrets.env}"
if [[ -f "$SECRETS" ]]; then
  while IFS= read -r v; do
    [[ ${#v} -ge 8 ]] || continue
    hit=$(printf '%s\0' $files | xargs -0 grep -alF -- "$v" 2>/dev/null || true)
    if [[ -n "$hit" ]]; then echo "[FAIL] a value from the secrets file appears in: $hit"; fail=1; fi
  done < <(sed -n 's/^export [A-Z_]*=//p' "$SECRETS" | tr -d "'\"")
fi

# 3. Common credential formats.
hit=$(printf '%s\0' $files | xargs -0 grep -aIlE "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30}|sk-[A-Za-z0-9]{20,}|xox[bp]-" 2>/dev/null || true)
if [[ -n "$hit" ]]; then echo "[FAIL] credential-like text in: $hit"; fail=1; fi

# 4. GitHub rejects files over 100 MB and warns over 50 MB.
for f in $files; do
  [[ -f "$f" ]] || continue
  s=$(stat -c %s "$f")
  if (( s > 50*1024*1024 )); then echo "[FAIL] larger than 50 MB: $f"; fail=1; fi
done

if (( fail )); then echo "Not safe to push. Fix the items above."; exit 1; fi
echo "[OK] $(echo "$files" | wc -l) files checked: no secrets, personal databases or oversized files."
