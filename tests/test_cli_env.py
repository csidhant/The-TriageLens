from triage import cli

def _num_ctx(monkeypatch, value):
    seen = {}
    if value is None:
        monkeypatch.delenv("TRIAGE_NUM_CTX", raising=False)
    else:
        monkeypatch.setenv("TRIAGE_NUM_CTX", value)
    monkeypatch.setattr(cli, "cmd_evaluate", lambda a: seen.setdefault("n", a.num_ctx) and 0)
    cli.main(["evaluate", "--model", "m"])
    return seen["n"]

def test_num_ctx_default(monkeypatch):
    assert _num_ctx(monkeypatch, None) == 4096

def test_num_ctx_from_env(monkeypatch):
    assert _num_ctx(monkeypatch, "8192") == 8192
