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
    "http://localhost:1234/v1",
    "http://localhost:11434/v1",
    "http://localhost:8080/v1",
)

# Short per-endpoint timeout — any longer and the UI drag becomes
# visible.
PROBE_TIMEOUT_SEC = 1.5

# Hard cap: don't let a misconfigured env var fan out to hundreds
# of HTTP probes.
MAX_CANDIDATES = 16


@dataclass(slots=True)
class LocalEndpoint:
    """One responder."""

    base_url: str
    server_hint: str  # "LM Studio" / "Ollama" / "llama.cpp" / "Unknown"
    models: list[str] = field(default_factory=list)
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
    srv = (headers.get("server") or "").lower()
    if "ollama" in srv:
        return "Ollama"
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


async def _probe_one(
    client: httpx.AsyncClient, base_url: str
) -> LocalEndpoint | None:
    """Probe one endpoint. None when it did not respond successfully."""
    try:
        res = await client.get(f"{base_url}/models", timeout=PROBE_TIMEOUT_SEC)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout):
        return None
    except httpx.HTTPError:
        return None
    if res.status_code >= 400:
        return None
    try:
        body = res.json()
    except ValueError:
        return None
    # OpenAI-shape: {"data": [{"id": "..."}]}
    # Some servers return {"models": [...]} — accept both.
    raw = body.get("data") or body.get("models") or []
    models: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            mid = item.get("id") or item.get("name")
            if mid:
                models.append(str(mid))
        elif isinstance(item, str):
            models.append(item)
    return LocalEndpoint(
        base_url=base_url,
        server_hint=_server_hint(base_url, res.headers),
        models=models[:50],  # cap: a huge list bloats the API payload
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


async def probe_custom(base_url: str) -> LocalEndpoint:
    """Probe one operator-supplied URL. Always returns a LocalEndpoint;
    `error` is populated when the probe failed so the UI can surface
    the reason instead of a silent "nothing found"."""
    base_url = base_url.rstrip("/")
    async with httpx.AsyncClient() as client:
        try:
            res = await client.get(
                f"{base_url}/models", timeout=PROBE_TIMEOUT_SEC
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
    raw = body.get("data") or body.get("models") or []
    models: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            mid = item.get("id") or item.get("name")
            if mid:
                models.append(str(mid))
        elif isinstance(item, str):
            models.append(item)
    return LocalEndpoint(
        base_url=base_url,
        server_hint=_server_hint(base_url, res.headers),
        models=models[:50],
    )
