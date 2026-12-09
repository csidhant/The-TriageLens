"""Machine resources, read from /proc and the file system (Linux). Used by the scan memory guard and
`triage doctor`. Every function returns None when the value cannot be read, so callers treat
"unknown" as "do not block"."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

MEMINFO = Path("/proc/meminfo")


def _meminfo_kb(field: str, path: Path = MEMINFO) -> int | None:
    try:
        for line in path.read_text().splitlines():
            name, _, rest = line.partition(":")
            if name == field:
                return int(rest.split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return None


def mem_available_mb(path: Path = MEMINFO) -> int | None:
    kb = _meminfo_kb("MemAvailable", path)
    return None if kb is None else kb // 1024


def mem_total_mb(path: Path = MEMINFO) -> int | None:
    kb = _meminfo_kb("MemTotal", path)
    return None if kb is None else kb // 1024


def cpu_count() -> int | None:
    return os.cpu_count()


def disk_free_gb(path: str | Path = ".") -> float | None:
    try:
        return round(shutil.disk_usage(path).free / 1024 ** 3, 1)
    except OSError:
        return None
