"""The engine interface: start(target, plan) -> handle, progress(handle), stop(handle), results(handle).

The runner calls `progress` in a loop. Each call does a bounded amount of work (one ZAP status poll, or a
few HTTP requests) and returns 0-100, so a stop request or a DNS change is noticed within one poll.
Engines append human-readable lines to `handle.log`; the runner moves them to the scan log.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable

from triage.scancats import Plan
from triage.scanfindings import ScanFinding


@dataclass(frozen=True)
class Target:
    origin: str                          # scheme://host:port/ (already through scanguard)
    pinned: frozenset[str]               # the addresses fixed when the job was created
    recheck: Callable[[], None] = lambda: None   # raises SafetyError if the name now resolves elsewhere


@dataclass
class Handle:
    engine: str
    target: Target
    plan: Plan
    phase: str = ""
    done: bool = False
    stopped: bool = False
    log: list[str] = field(default_factory=list)
    state: dict = field(default_factory=dict)

    def note(self, msg: str) -> None:
        self.log.append(msg)

    def drain(self) -> list[str]:
        out, self.log[:] = list(self.log), []
        return out


class Engine(ABC):
    name: str = ""

    @abstractmethod
    def start(self, target: Target, plan: Plan) -> Handle: ...

    @abstractmethod
    def progress(self, handle: Handle) -> int: ...

    @abstractmethod
    def stop(self, handle: Handle) -> None: ...

    @abstractmethod
    def results(self, handle: Handle) -> list[ScanFinding]: ...

    def close(self, handle: Handle) -> None:
        """Undo any engine settings changed for this job. Called even after a failure."""
