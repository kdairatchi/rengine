"""[sidecar-ok: DockerHub discovery client — new data source feeding the existing marketplace install flow, no stock external-registry pattern exists.]

DockerHub discovery — searches hub.docker.com for candidate

Includes a tiny per-process sliding-window throttle (`acquire_slot`)
so the API can refuse to hammer DockerHub's 100/6h anonymous quota.
Operators get a 429 instead of a silent IP ban on the shared host.
artifact-scanner images operators can install.

Pure HTTP client over the public v2 API. No authentication required
for search / tag listing on public repos. The output is a list of
candidate packs — NOT auto-installed. The operator picks, reviews
the manifest hint, and installs via the existing /marketplace install
endpoint.

What this does NOT do:
- Pull images (the install_recipe handles that).
- Trust anything from the registry — image names are displayed as-is
  but every install still routes through the operator's approval.
- Rank by "safety" — we have no reliable signal for that.

Rate limiting: DockerHub allows 100 anonymous search requests per
6 hours per IP. Every call here is ONE search call. Cache the result
when wiring into the API if you expect heavy fan-out.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_HUB_SEARCH = "https://hub.docker.com/v2/search/repositories/"
_HUB_TAGS_TMPL = "https://hub.docker.com/v2/repositories/{ns}/{name}/tags/"
_DEFAULT_TIMEOUT_S = 10.0
_MAX_RESULTS = 25

# Per-process sliding window — tune via env if your fleet shares a
# NAT with other DockerHub consumers. Anonymous quota is 100 search
# calls / 6h, so our default of 60 calls / hour leaves headroom for
# everyone else on this IP.
_RATE_WINDOW_S = 3600.0
_RATE_LIMIT = 60
_rate_log: list[float] = []
_rate_lock: "asyncio.Lock | None" = None


def _rate_check() -> tuple[bool, int]:
    """Returns (ok, retry_after_seconds).

    Pure function — never raises. Trims expired entries from the log
    before deciding. Thread-safe at the GIL level; the async caller
    serializes further under `_rate_lock`.
    """
    import time

    now = time.monotonic()
    cutoff = now - _RATE_WINDOW_S
    while _rate_log and _rate_log[0] < cutoff:
        _rate_log.pop(0)
    if len(_rate_log) >= _RATE_LIMIT:
        retry_after = int(_rate_log[0] + _RATE_WINDOW_S - now) + 1
        return False, max(1, retry_after)
    _rate_log.append(now)
    return True, 0


async def acquire_slot() -> tuple[bool, int]:
    """Async wrapper that serializes rate-limit checks across concurrent
    requests. Returns (True, 0) on success or (False, retry_after_s)
    when the window is full."""
    import asyncio

    global _rate_lock
    if _rate_lock is None:
        _rate_lock = asyncio.Lock()
    async with _rate_lock:
        return _rate_check()


@dataclass(frozen=True, slots=True)
class DiscoveryCandidate:
    """One image that a `search()` call surfaced."""

    image: str  # full reference, e.g. "owner/foo"
    description: str
    star_count: int
    pull_count: int
    is_official: bool
    last_updated: str | None
    suggested_tag: str | None = None
    suggested_capability_name: str = ""
    suggested_manifest: dict[str, Any] = field(default_factory=dict)


async def search(
    query: str, *, limit: int = 10
) -> list[DiscoveryCandidate]:
    """Search DockerHub for images matching `query`.

    Returns up to `limit` candidates (capped at 25). Each result is
    enriched with a suggested manifest skeleton the operator can
    customize before installing.
    """
    q = (query or "").strip()
    if not q:
        return []
    limit = max(1, min(limit, _MAX_RESULTS))
    params = {"query": q, "page_size": limit}
    try:
        async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT_S) as client:
            resp = await client.get(_HUB_SEARCH, params=params)
            resp.raise_for_status()
            data = resp.json() or {}
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("dockerhub search failed: %s", exc)
        return []

    results: list[DiscoveryCandidate] = []
    for row in (data.get("results") or [])[:limit]:
        name = row.get("repo_name") or ""
        if not name:
            continue
        slug = _slug_from_image(name)
        results.append(
            DiscoveryCandidate(
                image=name,
                description=(row.get("short_description") or "")[:400],
                star_count=int(row.get("star_count") or 0),
                pull_count=int(row.get("pull_count") or 0),
                is_official=bool(row.get("is_official")),
                last_updated=row.get("last_updated"),
                suggested_capability_name=slug,
                suggested_manifest=_manifest_hint(name, slug),
            )
        )
    return results


async def latest_tag(image: str) -> str | None:
    """Return the most recently published tag for `image`.

    `image` is `namespace/name`; the function hits the v2 tags API.
    Returns None on any error — operator sees an empty hint and can
    specify the tag manually.
    """
    if not image or "/" not in image:
        return None
    ns, _, name = image.partition("/")
    url = _HUB_TAGS_TMPL.format(ns=ns, name=name)
    try:
        async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT_S) as client:
            resp = await client.get(url, params={"page_size": 5})
            resp.raise_for_status()
            data = resp.json() or {}
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("dockerhub tag lookup failed for %s: %s", image, exc)
        return None
    results = data.get("results") or []
    for r in results:
        tag_name = r.get("name")
        if tag_name and tag_name != "latest":
            return str(tag_name)
    if results and results[0].get("name"):
        return str(results[0]["name"])
    return None


def _slug_from_image(image: str) -> str:
    """Derive a reasonable capability_name slug from an image ref."""
    cleaned = image.lower().replace("/", ".").replace("_", "-")
    return f"dh.{cleaned}"[:120]


def _manifest_hint(image: str, slug: str) -> dict[str, Any]:
    """Return a ContainerManifest skeleton the operator edits before
    installing. Defaults are the same safe envelope the live provider
    enforces."""
    return {
        "capability_name": slug,
        "image": image + ":latest",
        "argv_template": ["scan", "--json", "{blob_path}"],
        "supports_kinds": ["elf", "pe", "macho", "apk", "ipa"],
        "timeout_s": 60,
        "memory": "512m",
        "cpus": "1.0",
        "network": "none",
        "run_as_user": "65534:65534",
        "read_only_root": True,
    }
