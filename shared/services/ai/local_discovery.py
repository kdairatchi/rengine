"""Local-AI discovery — probe common OpenAI-compatible endpoints.

The fork's AI layer already routes to any OpenAI-compatible server via
`AIProvider.OPENAI_COMPATIBLE` + `base_url`. This module just closes
the "operator had to type the URL" gap:

1. Reads a candidate list from the LOCAL_AI_ENDPOINTS env var,
   falling back to common defaults for LM Studio, Ollama, and
   llama.cpp running on the same host or on the Docker host.

2. Issues GET <base>/models in parallel with a short timeout.

3. Returns the responders + their model ids so the UI can offer a
   one-click "use this endpoint" button.

VPS note: the autodetect candidates include host.docker.internal
URLs for operators running the local model on their workstation and
tunneling to the VPS. When that isn't the shape, the operator sets
LOCAL_AI_ENDPOINTS in the compose env to point at the remote URL —
nothing hardcoded. A POST to /ai/local/discover with a custom
base_url also probes on demand without changing env.
"""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field

import httpx


# Probed if LOCAL_AI_ENDPOINTS is unset. The order is a heuristic:
# host.docker.internal first because in reNgine's compose topology
# the API container usually reaches the host through it, but we
# still try localhost in case someone runs api + LM Studio on the
# same host outside Docker.
DEFAULT_CANDIDATES = (
    "http://host.docker.internal:1234/v1",   # LM Studio
    "http://host.docker.internal:11434/v1",  # Ollama
    "http://host.docker.internal:8080/v1",   # llama.cpp server
    "http://host.docker.internal:1337/v1",   # AtomicChat (llama.cpp backed)
    "http://localhost:1234/v1",
    "http://localhost:11434/v1",
    "http://localhost:8080/v1",
    "http://localhost:1337/v1",              # AtomicChat local
)

# Short per-endpoint timeout — any longer and the UI drag becomes
# visible.
PROBE_TIMEOUT_SEC = 1.5

# Hard cap: don't let a misconfigured env var fan out to hundreds
# of HTTP probes.
MAX_CANDIDATES = 16


@dataclass(slots=True)
class LocalModel:
    """One model as the server reported it. Fields are best-effort:
    local servers vary (LM Studio returns OpenAI-shape with no size;
    Ollama returns `size`, `details.parameter_size`, `context_length`;
    llama.cpp mostly returns the id alone). Null means not reported."""

    id: str
    size_bytes: int | None = None   # Ollama: `size`
    parameter_size: str | None = None  # Ollama: `details.parameter_size`
    context_length: int | None = None  # Ollama/vLLM: `context_length`
    loaded: bool | None = None  # LM Studio: `state == "loaded"`


@dataclass(slots=True)
class LocalEndpoint:
    """One responder."""

    base_url: str
    server_hint: str  # "LM Studio" / "Ollama" / "llama.cpp" / "Unknown"
    models: list[LocalModel] = field(default_factory=list)
    latency_ms: int | None = None  # GET /models round-trip; populated on success
    error: str | None = None  # populated only for a probed-but-failed custom URL


def _server_hint(base_url: str, headers: httpx.Headers) -> str:
    """Best-effort fingerprint. The port is the biggest tell:
    LM Studio defaults to 1234, Ollama to 11434, llama.cpp
    server to 8080. We also peek at the Server header and a
    model id convention."""
    if ":1234" in base_url:
        return "LM Studio"
    if ":11434" in base_url:
        return "Ollama"
    if ":8080" in base_url:
        return "llama.cpp"
    if ":1337" in base_url:
        return "AtomicChat"
    srv = (headers.get("server") or "").lower()
    if "ollama" in srv:
        return "Ollama"
    if "atomic" in srv:
        return "AtomicChat"
    if "llama" in srv:
        return "llama.cpp"
    return "Unknown"


def candidates_from_env(env: dict[str, str] | None = None) -> list[str]:
    """Parse LOCAL_AI_ENDPOINTS from env. Comma-sep list of base URLs.
    Falls back to DEFAULT_CANDIDATES when unset or empty."""
    env = env if env is not None else os.environ
    raw = (env.get("LOCAL_AI_ENDPOINTS") or "").strip()
    if not raw:
        return list(DEFAULT_CANDIDATES)
    urls: list[str] = []
    for part in raw.split(","):
        url = part.strip()
        if not url:
            continue
        # Soft normalize: tolerate trailing slash so the operator's
        # typing habits don't matter.
        url = url.rstrip("/")
        if url and url not in urls:
            urls.append(url)
    return urls[:MAX_CANDIDATES]


def _parse_models(body: dict) -> list[LocalModel]:
    """Extract models from an OpenAI/Ollama-shape body.

    OpenAI-shape: {"data": [{"id": "qwen"}]}.
    LM Studio adds {"state": "loaded"|"not-loaded"} per row.
    Ollama: {"models": [{"name": "codellama", "size": 123, "details": {
        "parameter_size": "7B"}, "model_info": {"context_length": 8192}}]}.
    """
    raw = body.get("data") or body.get("models") or []
    out: list[LocalModel] = []
    for item in raw:
        if isinstance(item, str):
            out.append(LocalModel(id=item))
            continue
        if not isinstance(item, dict):
            continue
        mid = item.get("id") or item.get("name") or item.get("model")
        if not mid:
            continue
        details = item.get("details") or {}
        mi = item.get("model_info") or {}
        state = item.get("state")
        out.append(LocalModel(
            id=str(mid),
            size_bytes=item.get("size") if isinstance(item.get("size"), int) else None,
            parameter_size=details.get("parameter_size")
                or details.get("parameterSize"),
            context_length=(
                item.get("context_length")
                or mi.get("context_length")
                or mi.get("ctx_len")
            ),
            loaded=(state == "loaded") if isinstance(state, str) else None,
        ))
    return out[:50]  # cap — a huge list bloats the API payload


async def _probe_one(
    client: httpx.AsyncClient, base_url: str
) -> LocalEndpoint | None:
    """Probe one endpoint. None when it did not respond successfully."""
    start = time.monotonic()
    try:
        res = await client.get(f"{base_url}/models", timeout=PROBE_TIMEOUT_SEC)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout):
        return None
    except httpx.HTTPError:
        return None
    latency_ms = int((time.monotonic() - start) * 1000)
    if res.status_code >= 400:
        return None
    try:
        body = res.json()
    except ValueError:
        return None
    return LocalEndpoint(
        base_url=base_url,
        server_hint=_server_hint(base_url, res.headers),
        models=_parse_models(body),
        latency_ms=latency_ms,
    )


async def discover(
    candidates: list[str] | None = None,
) -> list[LocalEndpoint]:
    """Probe every candidate in parallel; return responders.

    candidates=None reads from LOCAL_AI_ENDPOINTS env (with defaults).
    """
    if candidates is None:
        candidates = candidates_from_env()
    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(
            *(_probe_one(client, url) for url in candidates),
            return_exceptions=False,
        )
    return [r for r in results if r is not None]


async def probe_custom(
    base_url: str, api_key: str | None = None
) -> LocalEndpoint:
    """Probe one operator-supplied URL. Always returns a LocalEndpoint;
    `error` is populated when the probe failed so the UI can surface
    the reason instead of a silent "nothing found".

    `api_key` is forwarded as Bearer for remote servers that gate /v1/models.
    """
    base_url = base_url.rstrip("/")
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    async with httpx.AsyncClient() as client:
        start = time.monotonic()
        try:
            res = await client.get(
                f"{base_url}/models",
                timeout=PROBE_TIMEOUT_SEC,
                headers=headers,
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            return LocalEndpoint(
                base_url=base_url, server_hint="Unknown",
                error=f"no connection: {exc.__class__.__name__}",
            )
        except httpx.ReadTimeout:
            return LocalEndpoint(
                base_url=base_url, server_hint="Unknown",
                error="read timeout",
            )
        except httpx.HTTPError as exc:
            return LocalEndpoint(
                base_url=base_url, server_hint="Unknown",
                error=f"http error: {exc.__class__.__name__}",
            )
        latency_ms = int((time.monotonic() - start) * 1000)
        if res.status_code >= 400:
            return LocalEndpoint(
                base_url=base_url, server_hint="Unknown",
                error=f"HTTP {res.status_code}",
            )
        try:
            body = res.json()
        except ValueError:
            return LocalEndpoint(
                base_url=base_url, server_hint="Unknown",
                error="server did not return JSON",
            )
    return LocalEndpoint(
        base_url=base_url,
        server_hint=_server_hint(base_url, res.headers),
        models=_parse_models(body),
        latency_ms=latency_ms,
    )


# ---------- Live test of a specific model ----------

TEST_CHAT_TIMEOUT_SEC = 10.0
TEST_PROMPT = "Say exactly: pong"


@dataclass(slots=True)
class LocalTestResult:
    """Outcome of POSTing one chat/completions call."""

    ok: bool
    latency_ms: int
    reply: str | None = None   # first assistant message content (truncated)
    error: str | None = None


async def test_model(
    base_url: str, model: str, api_key: str | None = None
) -> LocalTestResult:
    """Send a tiny chat completion to prove the model actually responds.

    Not every /models entry is actually usable (LM Studio lists
    downloaded-but-not-loaded models; some Ollama instances list
    aliases). A quick POST catches those before the operator wires
    the connection into their hunt.

    `api_key` is forwarded as Bearer when provided. For truly-local
    servers that accept any token, we keep the "local" shape so
    auth-aware proxies in front of one still see a header.
    """
    base_url = base_url.rstrip("/")
    bearer = api_key if api_key else "local"
    start = time.monotonic()
    async with httpx.AsyncClient(timeout=TEST_CHAT_TIMEOUT_SEC) as client:
        try:
            res = await client.post(
                f"{base_url}/chat/completions",
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": TEST_PROMPT}],
                    "max_tokens": 16,
                    "stream": False,
                    "temperature": 0,
                },
                headers={
                    "Authorization": f"Bearer {bearer}",
                    "Content-Type": "application/json",
                },
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            return LocalTestResult(
                ok=False,
                latency_ms=int((time.monotonic() - start) * 1000),
                error=f"no connection: {exc.__class__.__name__}",
            )
        except httpx.ReadTimeout:
            return LocalTestResult(
                ok=False,
                latency_ms=int((time.monotonic() - start) * 1000),
                error="read timeout — model may not be loaded",
            )
        except httpx.HTTPError as exc:
            return LocalTestResult(
                ok=False,
                latency_ms=int((time.monotonic() - start) * 1000),
                error=f"http error: {exc.__class__.__name__}",
            )
    latency_ms = int((time.monotonic() - start) * 1000)
    if res.status_code >= 400:
        detail = ""
        try:
            detail = res.json().get("error", {}).get("message", "") or ""
        except (ValueError, AttributeError):
            detail = res.text[:200]
        return LocalTestResult(
            ok=False, latency_ms=latency_ms,
            error=f"HTTP {res.status_code}: {detail[:200]}" if detail
                else f"HTTP {res.status_code}",
        )
    try:
        body = res.json()
    except ValueError:
        return LocalTestResult(
            ok=False, latency_ms=latency_ms,
            error="chat/completions did not return JSON",
        )
    choices = body.get("choices") or []
    if not choices:
        return LocalTestResult(
            ok=False, latency_ms=latency_ms,
            error="no choices in response",
        )
    msg = choices[0].get("message") or {}
    content = (msg.get("content") or "").strip()
    return LocalTestResult(
        ok=True,
        latency_ms=latency_ms,
        reply=content[:200] if content else None,
    )
