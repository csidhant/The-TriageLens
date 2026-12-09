"""Clients for a local model server (standard library only).

Two kinds of server are supported, chosen with TRIAGE_LLM_API:

- "ollama" (default): Ollama's native API, e.g. http://127.0.0.1:11434
- "openai": any OpenAI-compatible server on this laptop, e.g. LM Studio
  (http://127.0.0.1:1234) or llama.cpp's llama-server (http://127.0.0.1:8081)

TRIAGE_LLM_URL sets the address (TRIAGE_OLLAMA_URL still works for Ollama).
Every client is checked by safety.assert_local_llm first (NFR1): loopback, or a
VM host-only address listed in TRIAGE_LLM_HOSTONLY. The model gets no tools and
sends no traffic: it only receives text and returns text.

Qwen3-family models can "think" before answering. TRIAGE_THINK=off asks the
server not to (Ollama `think: false`; for OpenAI-compatible servers the prompt
gets Qwen's `/no_think` switch). Any <think>...</think> block left in a reply is
removed by evaluate.clean_reply before the JSON is parsed.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from dataclasses import dataclass

from triage.safety import assert_local_llm
from triage.schema import TriageOutput

DEFAULT_API = os.environ.get("TRIAGE_LLM_API", "ollama").lower()
DEFAULT_URL = os.environ.get("TRIAGE_LLM_URL") or os.environ.get("TRIAGE_OLLAMA_URL") or (
    "http://127.0.0.1:1234" if DEFAULT_API == "openai" else "http://127.0.0.1:11434"
)


def think_off() -> bool:
    return os.environ.get("TRIAGE_THINK", "").lower() in ("off", "0", "false", "no")


@dataclass
class LLMResult:
    model: str
    content: str
    latency_s: float
    prompt_tokens: int | None
    output_tokens: int | None


class _HTTPClient:
    def __init__(self, base_url: str, timeout_s: float = 600):
        assert_local_llm(base_url)
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read())

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(self.base_url + path, timeout=30) as resp:
            return json.loads(resp.read())


class OllamaClient(_HTTPClient):
    def __init__(self, base_url: str | None = None, timeout_s: float = 600):
        super().__init__(base_url or (DEFAULT_URL if DEFAULT_API == "ollama" else "http://127.0.0.1:11434"),
                         timeout_s)

    def list_models(self) -> list[dict]:
        return [{"name": m.get("name"), "digest": m.get("digest", ""), "size": m.get("size", 0)}
                for m in self._get("/api/tags").get("models", [])]

    def model_digest(self, model: str) -> str | None:
        """Digest of an installed model, for the run log (FR7)."""
        for m in self._get("/api/tags").get("models", []):
            if m.get("name") == model or m.get("model") == model:
                return m.get("digest")
        return None

    def chat(self, model: str, system: str, user: str, *, temperature: float = 0.2,
             seed: int | None = None, num_ctx: int = 4096, json_mode: bool = True,
             schema: dict | None = None) -> LLMResult:
        options: dict = {"temperature": temperature, "num_ctx": num_ctx}
        if seed is not None:
            options["seed"] = seed
        body = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "options": options,
        }
        if json_mode:
            body["format"] = "json"
        if think_off():
            body["think"] = False
        start = time.perf_counter()
        data = self._post("/api/chat", body)
        return LLMResult(
            model=model,
            content=data.get("message", {}).get("content", ""),
            latency_s=time.perf_counter() - start,
            prompt_tokens=data.get("prompt_eval_count"),
            output_tokens=data.get("eval_count"),
        )


class OpenAICompatClient(_HTTPClient):
    """LM Studio, llama.cpp llama-server, or another OpenAI-compatible local server."""

    def __init__(self, base_url: str | None = None, timeout_s: float = 600):
        super().__init__(base_url or (DEFAULT_URL if DEFAULT_API == "openai" else "http://127.0.0.1:1234"),
                         timeout_s)

    def list_models(self) -> list[dict]:
        return [{"name": m.get("id"), "digest": "", "size": 0} for m in self._get("/v1/models").get("data", [])]

    def model_digest(self, model: str) -> str | None:
        # These servers do not report a digest. Record the GGUF file's SHA-256
        # in lab/VERSIONS.md by hand (sha256sum <file>.gguf).
        return os.environ.get("TRIAGE_MODEL_DIGEST")

    def chat(self, model: str, system: str, user: str, *, temperature: float = 0.2,
             seed: int | None = None, num_ctx: int = 4096, json_mode: bool = True,
             schema: dict | None = None) -> LLMResult:
        if think_off():
            user = user + "\n/no_think"
        body: dict = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": temperature,
            "stream": False,
        }
        if seed is not None:
            body["seed"] = seed
        if json_mode:
            # LM Studio accepts only json_schema; llama-server accepts both.
            # TRIAGE_JSON_FORMAT=object switches to plain JSON mode if a server refuses.
            if os.environ.get("TRIAGE_JSON_FORMAT", "schema") == "object":
                body["response_format"] = {"type": "json_object"}
            else:
                body["response_format"] = {
                    "type": "json_schema",
                    # schema: the caller's output contract (condition D v2.0 sends its own); conditions B and C
                    # pass none and keep the v1.0 TriageOutput schema exactly as in the frozen runs.
                    "json_schema": {"name": "triage_output", "schema": schema or TriageOutput.model_json_schema()},
                }
        start = time.perf_counter()
        data = self._post("/v1/chat/completions", body)
        usage = data.get("usage") or {}
        choices = data.get("choices") or [{}]
        return LLMResult(
            model=model,
            content=(choices[0].get("message") or {}).get("content") or "",
            latency_s=time.perf_counter() - start,
            prompt_tokens=usage.get("prompt_tokens"),
            output_tokens=usage.get("completion_tokens"),
        )


def make_client(api: str | None = None, url: str | None = None):
    """The client chosen by TRIAGE_LLM_API / TRIAGE_LLM_URL, unless given explicitly."""
    api = (api or DEFAULT_API).lower()
    if api == "ollama":
        return OllamaClient(url)
    if api == "openai":
        return OpenAICompatClient(url)
    raise ValueError(f"TRIAGE_LLM_API must be 'ollama' or 'openai', not {api!r}")
