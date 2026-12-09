"""Shared test settings (Module 10): tests never read the real secrets file, and MFA secrets are encrypted with a
fixed test key, so every test exercises the same sealed storage as the dashboard."""
import pytest

from triage import secretstore

TEST_TOTP_KEY = "iWm3aJ3n0pV9mGqgZ5m0YtH3s8l1QWm3c2ZQe1o0b9k="


@pytest.fixture(autouse=True)
def _isolated_secrets(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("TRIAGE_SECRETS_FILE", str(tmp_path_factory.getbasetemp() / "no-secrets.env"))
    monkeypatch.setenv("TRIAGE_TOTP_KEY", TEST_TOTP_KEY)
    secretstore.clear_cache()
    yield
    secretstore.clear_cache()


@pytest.fixture(autouse=True)
def _structured_log(monkeypatch, tmp_path_factory):
    """Each test session writes the structured log to its own temporary file, never data/logs."""
    monkeypatch.setenv("TRIAGE_LOG_FILE", str(tmp_path_factory.getbasetemp() / "triage.jsonl"))


@pytest.fixture(autouse=True)
def _host_memory_unknown(monkeypatch):
    """Scan tests must not depend on how much memory the test machine has free: report it as unknown
    (the memory guard never blocks on unknown). Tests of the guard pass their own free_mb."""
    from triage import sysinfo
    monkeypatch.setattr(sysinfo, "mem_available_mb", lambda *a, **k: None)
