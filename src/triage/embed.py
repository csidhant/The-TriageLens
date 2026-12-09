"""Embedders for the knowledge base (brief module 1).

Two embedders, one interface (`name`, `fit`, `embed`):

- HashingEmbedder: works offline with no extra software. It is a lexical
  embedding (hashed word and word-pair counts, weighted by inverse document
  frequency, length-normalised), so it finds records that share vocabulary
  with the query. It does not understand synonyms.
- LlamaEmbedder: asks the local model server (the same host-only server used
  for triage, checked by safety.assert_local_llm) for real semantic vectors
  through /v1/embeddings. The server must be started with embeddings enabled
  and a model that supports them.

A vector is a sparse dict {index: weight} for both, so the store is the same.
The knowledge base remembers which embedder built it and refuses to search
with a different one.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import urllib.request

from triage.safety import assert_local_llm

Vector = dict[int, float]
_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    words = _WORD.findall(text.lower())
    return words + [f"{a}_{b}" for a, b in zip(words, words[1:])]


def _norm(v: Vector) -> Vector:
    n = math.sqrt(sum(x * x for x in v.values()))
    return {k: x / n for k, x in v.items()} if n else {}


def cosine(a: Vector, b: Vector) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(x * b.get(k, 0.0) for k, x in a.items())


class HashingEmbedder:
    def __init__(self, dim: int = 2048):
        self.dim = dim
        self.idf: dict[int, float] = {}

    @property
    def name(self) -> str:
        return f"hashing-tfidf-{self.dim}"

    def _bucket(self, token: str) -> tuple[int, int]:
        h = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=8).digest(), "big")
        return h % self.dim, 1 if (h >> 63) & 1 else -1

    def fit(self, texts: list[str]) -> None:
        df: dict[int, int] = {}
        for t in texts:
            for b in {self._bucket(tok)[0] for tok in _tokens(t)}:
                df[b] = df.get(b, 0) + 1
        n = max(len(texts), 1)
        self.idf = {b: math.log((1 + n) / (1 + c)) + 1.0 for b, c in df.items()}

    def embed(self, text: str) -> Vector:
        v: Vector = {}
        for tok in _tokens(text):
            b, sign = self._bucket(tok)
            v[b] = v.get(b, 0.0) + sign
        return _norm({b: (1 + math.log(abs(x))) * (1 if x > 0 else -1) * self.idf.get(b, 1.0)
                      for b, x in v.items() if x})

    def state(self) -> str:
        return json.dumps({"dim": self.dim, "idf": {str(k): round(x, 6) for k, x in self.idf.items()}})

    @classmethod
    def from_state(cls, state: str) -> "HashingEmbedder":
        d = json.loads(state)
        e = cls(d["dim"])
        e.idf = {int(k): x for k, x in d["idf"].items()}
        return e


class LlamaEmbedder:
    """Semantic vectors from the local model server (OpenAI-compatible /v1/embeddings)."""

    def __init__(self, base_url: str, model: str = "default", timeout_s: float = 120):
        assert_local_llm(base_url)
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    @property
    def name(self) -> str:
        return f"llama-server:{self.model}"

    def fit(self, texts: list[str]) -> None:  # nothing to learn
        return None

    def embed(self, text: str) -> Vector:
        body = json.dumps({"model": self.model, "input": text[:6000]}).encode()
        req = urllib.request.Request(self.base_url + "/v1/embeddings", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            vec = json.loads(resp.read())["data"][0]["embedding"]
        return _norm({i: float(x) for i, x in enumerate(vec) if x})

    def state(self) -> str:
        return json.dumps({"base_url": self.base_url, "model": self.model})

    @classmethod
    def from_state(cls, state: str) -> "LlamaEmbedder":
        d = json.loads(state)
        return cls(d["base_url"], d["model"])


def from_name(name: str, state: str):
    if name.startswith("hashing-tfidf"):
        return HashingEmbedder.from_state(state)
    if name.startswith("llama-server"):
        return LlamaEmbedder.from_state(state)
    raise ValueError(f"unknown embedder {name!r}")
