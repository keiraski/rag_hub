"""Hybrid embedding client supporting local fastembed ONNX, GigaChat, and OpenAI-compatible APIs."""

from functools import lru_cache
import os
import time
import uuid

import httpx

_GIGACHAT_TOKEN: str = ""
_GIGACHAT_EXPIRES_AT: float = 0.0


def current_provider_info() -> tuple[str, str, int]:
    """Return active embedding provider, model name, and expected vector dimensions."""
    provider = os.getenv("EMBEDDING_PROVIDER", "local").strip().lower()
    if provider == "gigachat":
        model = os.getenv("GIGACHAT_EMBED_MODEL", "Embeddings").strip()
        dim = 2560 if "GigaR" in model else 1024
        return "gigachat", model, dim
    if provider == "openai_compat":
        model = os.getenv("OPENAI_EMBED_MODEL", "nomic-embed-text").strip()
        dim = int(os.getenv("OPENAI_EMBED_DIM", "768"))
        return "openai_compat", model, dim
    model = os.getenv("LOCAL_EMBEDDING_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2").strip()
    return "local", model, 384


def embed_texts(texts: list[str], purpose: str = "passage") -> tuple[list[list[float]], str, str, int]:
    """Generate vector embeddings with provider-specific prefixes."""
    provider, model, _ = current_provider_info()
    if provider == "gigachat":
        vecs = _embed_gigachat(texts, model)
        return vecs, provider, model, len(vecs[0]) if vecs else 1024
    if provider == "openai_compat":
        vecs = _embed_openai_compat(texts, model)
        return vecs, provider, model, len(vecs[0]) if vecs else 768

    vecs = _embed_local_fastembed(texts, model, purpose)
    return vecs, provider, model, len(vecs[0]) if vecs else 384


@lru_cache(maxsize=2)
def _load_fastembed_model(model_name: str):
    from fastembed import TextEmbedding

    cache_dir = os.getenv("FASTEMBED_CACHE_PATH", "/app/models")
    local_only = os.getenv("HF_HUB_OFFLINE", "0") == "1"
    return TextEmbedding(model_name=model_name, cache_dir=cache_dir, local_files_only=local_only)


def _embed_local_fastembed(texts: list[str], model_name: str, purpose: str) -> list[list[float]]:
    formatted = texts
    if "e5" in model_name.lower():
        prefix = "query: " if purpose == "query" else "passage: "
        formatted = [t if t.startswith(("query: ", "passage: ")) else prefix + t for t in texts]
    embedder = _load_fastembed_model(model_name)
    return [vec.tolist() for vec in embedder.embed(formatted)]


def _embed_openai_compat(texts: list[str], model: str) -> list[list[float]]:
    base_url = os.getenv("OPENAI_BASE_URL", "http://host.docker.internal:11434/v1").rstrip("/")
    api_key = os.getenv("OPENAI_API_KEY", "ollama")
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(
            f"{base_url}/embeddings",
            headers=headers,
            json={"model": model, "input": texts},
        )
        resp.raise_for_status()
        payload = resp.json()
    items = sorted(payload["data"], key=lambda x: x["index"])
    return [item["embedding"] for item in items]


def _embed_gigachat(texts: list[str], model: str) -> list[list[float]]:
    token = _get_gigachat_token()
    ca_bundle = os.getenv("GIGACHAT_CA_BUNDLE", "/app/certs/russian_trusted_root_ca.pem")
    verify: str | bool = ca_bundle if os.path.exists(ca_bundle) else True
    with httpx.Client(timeout=30.0, verify=verify) as client:
        resp = client.post(
            "https://gigachat.devices.sberbank.ru/api/v1/embeddings",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"model": model, "input": texts},
        )
        resp.raise_for_status()
        payload = resp.json()
    items = sorted(payload["data"], key=lambda x: x["index"])
    return [item["embedding"] for item in items]


def _get_gigachat_token() -> str:
    global _GIGACHAT_TOKEN, _GIGACHAT_EXPIRES_AT
    now = time.time()
    if _GIGACHAT_TOKEN and now < _GIGACHAT_EXPIRES_AT:
        return _GIGACHAT_TOKEN

    creds = os.getenv("GIGACHAT_CREDENTIALS", "").strip()
    if not creds:
        raise RuntimeError("GIGACHAT_CREDENTIALS is empty")
    scope = os.getenv("GIGACHAT_SCOPE", "GIGACHAT_API_PERS").strip()
    ca_bundle = os.getenv("GIGACHAT_CA_BUNDLE", "/app/certs/russian_trusted_root_ca.pem")
    verify: str | bool = ca_bundle if os.path.exists(ca_bundle) else True

    with httpx.Client(timeout=20.0, verify=verify) as client:
        resp = client.post(
            "https://ngw.devices.sberbank.ru:9443/api/v2/oauth",
            headers={
                "Authorization": f"Basic {creds}",
                "RqUID": str(uuid.uuid4()),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data={"scope": scope},
        )
        resp.raise_for_status()
        data = resp.json()

    _GIGACHAT_TOKEN = data["access_token"]
    expires_ms = data.get("expires_at")
    if isinstance(expires_ms, (int, float)) and expires_ms > 0:
        _GIGACHAT_EXPIRES_AT = (expires_ms / 1000.0) - 60.0
    else:
        _GIGACHAT_EXPIRES_AT = now + 25 * 60
    return _GIGACHAT_TOKEN
