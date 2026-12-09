import pytest

from triage.llm import OllamaClient
from triage.safety import SafetyError, assert_lab_target, assert_local_llm


@pytest.mark.parametrize("url", ["http://127.0.0.1:3000/rest", "http://localhost:3000/", "http://juice-shop:3000/#/"])
def test_lab_targets_allowed(url):
    assert_lab_target(url)


@pytest.mark.parametrize("url", ["http://example.com/", "http://127.0.0.1:8080/", "http://juice-shop.example.com:3000/",
                                 "http://10.0.0.5:3000/", "ftp://127.0.0.1:3000/"])
def test_nfr2_non_lab_targets_refused(url):
    with pytest.raises(SafetyError):
        assert_lab_target(url)


def test_lab_allowlist_override(monkeypatch):
    monkeypatch.setenv("TRIAGE_LAB_ALLOWLIST", "192.168.56.10:3000")
    assert_lab_target("http://192.168.56.10:3000/")
    with pytest.raises(SafetyError):
        assert_lab_target("http://127.0.0.1:3000/")


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434"])
def test_local_llm_allowed(url):
    assert_local_llm(url)


@pytest.mark.parametrize("url", ["https://api.example.com", "http://192.168.1.20:11434", "http://0.0.0.0:11434"])
def test_nfr1_remote_llm_refused(url):
    with pytest.raises(SafetyError):
        assert_local_llm(url)


def test_hostonly_adapter_must_be_listed(monkeypatch):
    with pytest.raises(SafetyError):
        assert_local_llm("http://192.168.56.1:11434")
    monkeypatch.setenv("TRIAGE_LLM_HOSTONLY", "192.168.56.1")
    assert_local_llm("http://192.168.56.1:11434")


def test_client_refuses_remote_server():
    with pytest.raises(SafetyError):
        OllamaClient("https://ollama.example.com")


def test_openai_compatible_client_also_refuses_remote():
    from triage.llm import OpenAICompatClient, make_client

    with pytest.raises(SafetyError):
        OpenAICompatClient("http://203.0.113.5:1234")
    assert type(make_client("openai", "http://127.0.0.1:1234")).__name__ == "OpenAICompatClient"
    with pytest.raises(ValueError):
        make_client("cloud", "http://127.0.0.1:1")


def test_vm_hostonly_model_server(monkeypatch):
    from triage.llm import make_client

    monkeypatch.setenv("TRIAGE_LLM_HOSTONLY", "192.168.56.1")
    assert make_client("ollama", "http://192.168.56.1:11434").base_url == "http://192.168.56.1:11434"
