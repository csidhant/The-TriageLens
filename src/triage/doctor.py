"""`triage doctor`: one health check of everything TriageLens needs, each problem with the command that fixes it.

Read-only: it opens databases read-only, never prints a secret value, never sends a request outside this
machine and the configured model host, and never scans. Used by the CLI, the setup script and the admin
"System health" page.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from triage import migrate, secretstore, sysinfo

ROOT = Path(__file__).resolve().parents[2]

# sha256 of the frozen v1 study files, as recorded in docs/project_log.md. A mismatch means frozen data changed.
FROZEN = {
    "data/register.db": "6af1d5eeca2e9723023e505282646def00b0d97933a1c0806d2bd939e921d3be",
    "src/triage/prompts.py": "2204acff9c6fec40e4fa02784495acaea859d2cd2c4e3b22cd05b3e63c524d46",
    "data/labels.csv": "18dc8666a5f34f8648667a6934cf3e2255929abf9e4c31504208ee9db603a674",
}

DATABASES = {
    "web_users": "data/web_users.db",
    "scans": "data/scans.db",
    "uploads": "data/uploads.db",
    "knowledge": "data/knowledge.db",
    "evaluation": "data/evaluation.db",
}

LAB_START = {3000: "make lab-up", 4280: "make dvwa-up", 8443: "make bench-up"}

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass(frozen=True)
class Check:
    area: str
    name: str
    status: str          # ok | warn | fail
    detail: str
    fix: str = ""


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_python() -> list[Check]:
    v = sys.version_info
    out = [Check("System", "Python", OK if v >= (3, 11) else FAIL, f"{v.major}.{v.minor}.{v.micro}",
                 "" if v >= (3, 11) else "install Python 3.11 or newer")]
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    out.append(Check("System", "Virtual environment", OK if in_venv else WARN,
                     sys.prefix if in_venv else "not inside a virtual environment",
                     "" if in_venv else "run ./scripts/setup.sh, then: . .venv/bin/activate"))
    return out


def check_resources(mem_total=sysinfo.mem_total_mb, mem_free=sysinfo.mem_available_mb,
                    cpus=sysinfo.cpu_count, disk=sysinfo.disk_free_gb) -> list[Check]:
    out = []
    total, free = mem_total(), mem_free()
    if total is None:
        out.append(Check("System", "Memory", WARN, "could not read /proc/meminfo"))
    else:
        status = OK if total >= 7500 else (WARN if total >= 3800 else FAIL)
        out.append(Check("System", "Memory", status, f"{total} MB in total, {free if free is not None else '?'} MB free now",
                         "" if status == OK else "give the VM at least 8 GB RAM (12 GB if you run Burp and every lab app)"))
        if free is not None and free < 1024:
            out.append(Check("System", "Free memory", WARN, f"only {free} MB free: active scans will be refused",
                             "close other programs (VS Code, Burp) or stop lab apps you are not scanning"))
    n = cpus()
    if n is not None:
        out.append(Check("System", "CPU cores", OK if n >= 2 else WARN, str(n), "" if n >= 2 else "give the VM 2 to 4 cores"))
    gb = disk(ROOT)
    if gb is not None:
        out.append(Check("System", "Disk space", OK if gb >= 5 else WARN, f"{gb} GB free",
                         "" if gb >= 5 else "free some disk space (Docker images: docker system prune)"))
    return out


def check_config(root: Path = ROOT) -> list[Check]:
    out = []
    env = root / "kali.env"
    out.append(Check("Configuration", "kali.env", OK if env.exists() else FAIL,
                     "present" if env.exists() else "missing",
                     "" if env.exists() else "cp kali.env.example kali.env (or run ./scripts/setup.sh)"))
    if env.exists() and not os.environ.get("TRIAGE_LLM_URL"):
        out.append(Check("Configuration", "Settings loaded", WARN, "kali.env is not loaded in this terminal",
                         "source kali.env (or use make doctor / ./scripts/Start_TriageLens.sh, which load it)"))
    p = secretstore.path()
    if not p.exists():
        out.append(Check("Configuration", "Secrets file", FAIL, f"{p} is missing", "triage secrets-init"))
        return out
    try:
        secretstore.check(p)
    except secretstore.SecretsError as exc:
        out.append(Check("Configuration", "Secrets file", FAIL, str(exc), f"chmod 600 {p}"))
        return out
    values = secretstore.read(p)
    missing = [n for n in secretstore.NAMES if not values.get(n)]
    out.append(Check("Configuration", "Secrets file", WARN if missing else OK,
                     f"{p} (mode 600)" + (f"; missing: {', '.join(missing)}" if missing else "; all values set"),
                     "triage secrets-init (keeps existing values)" if missing else ""))
    return out


def check_databases(root: Path = ROOT) -> list[Check]:
    out = []
    for name, rel in DATABASES.items():
        p = root / rel
        latest = len(migrate.load(name))
        if not p.exists():
            out.append(Check("Data", rel, OK, "not created yet (created on first use)"))
            continue
        try:
            conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
            try:
                v = migrate.version(conn)
            finally:
                conn.close()
        except sqlite3.Error as exc:
            out.append(Check("Data", rel, FAIL, f"cannot open: {exc}", "restore it from a backup"))
            continue
        if v > latest:
            out.append(Check("Data", rel, FAIL, f"schema {v} is newer than this code ({latest})", "update the code (git pull)"))
        else:
            out.append(Check("Data", rel, OK, f"schema {v} of {latest}" + ("" if v == latest else "; upgraded on next start")))
    for rel, want in FROZEN.items():
        p = root / rel
        if not p.exists():
            out.append(Check("Frozen study", rel, FAIL, "missing", "restore it from the repository; never edit it"))
        else:
            same = _sha256(p) == want
            out.append(Check("Frozen study", rel, OK if same else FAIL, "unchanged" if same else "sha256 differs from the recorded value",
                             "" if same else "restore the original file (git checkout -- " + rel + "); frozen data must not change"))
    return out


def _port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_services(port_open=_port_open, model_up=None, zap_up=None, docker_ok=None) -> list[Check]:
    from triage import safety
    from triage.web import status
    out = []
    if docker_ok is None:
        docker_ok = _docker_ok
    d = docker_ok()
    out.append(Check("Services", "Docker", OK if d else WARN, "running" if d else "not available",
                     "" if d else "install Docker and start it: sudo systemctl start docker (the lab needs it)"))
    zap = (zap_up or (lambda: _probe(lambda: status._zap("http://127.0.0.1:8090"))))()
    out.append(Check("Services", "ZAP API (127.0.0.1:8090)", OK if zap else WARN, "running, key accepted" if zap else "not reachable",
                     "" if zap else "make zap-up (after: source kali.env); scans need it"))
    model = (model_up or (lambda: _probe(status._model)))()
    url = os.environ.get("TRIAGE_LLM_URL", "(TRIAGE_LLM_URL not set)")
    out.append(Check("Services", "Local AI model", OK if model else WARN, f"answering at {url}" if model else f"not reachable at {url}",
                     "" if model else "start llama-server on the Windows host, check TRIAGE_LLM_URL in kali.env; "
                                      "everything except AI analysis works without it"))
    seen = set()
    for entry in sorted(safety.lab_allowlist()):
        host, _, port = entry.rpartition(":")
        if not port.isdigit() or int(port) in seen or host not in ("127.0.0.1", "localhost"):
            continue
        seen.add(int(port))
        up = port_open("127.0.0.1", int(port))
        out.append(Check("Lab", f"127.0.0.1:{port}", OK if up else WARN, "answering" if up else "not running",
                         "" if up else LAB_START.get(int(port), "start this lab app")))
    return out


def _probe(fn) -> bool:
    try:
        return bool(fn())
    except Exception:  # noqa: BLE001 - any failure means "not reachable"
        return False


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=8).returncode == 0  # noqa: S603,S607
    except (OSError, subprocess.SubprocessError):
        return False


def run(root: Path = ROOT, services: bool = True) -> list[Check]:
    checks = check_python() + check_resources() + check_config(root) + check_databases(root)
    if services:
        checks += check_services()
    return checks


def summary(checks: list[Check]) -> str:
    fails = sum(c.status == FAIL for c in checks)
    warns = sum(c.status == WARN for c in checks)
    if fails:
        return f"{fails} problem(s) to fix and {warns} warning(s)"
    if warns:
        return f"ready, with {warns} warning(s)"
    return "everything is ready"


def render(checks: list[Check], colour: bool = False) -> str:
    marks = {OK: ("[ OK ]", "32"), WARN: ("[WARN]", "33"), FAIL: ("[FAIL]", "31")}
    lines, area = [], None
    for c in checks:
        if c.area != area:
            area = c.area
            lines.append(f"\n{area}")
        mark, code = marks[c.status]
        if colour:
            mark = f"\033[{code}m{mark}\033[0m"
        lines.append(f"  {mark} {c.name}: {c.detail}")
        if c.fix:
            lines.append(f"         fix: {c.fix}")
    lines.append(f"\nResult: {summary(checks)}")
    return "\n".join(lines)
