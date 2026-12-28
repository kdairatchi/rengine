"""Outbound-host allowlist for registry fetches.

The preview endpoint rejects any coord whose resolved host is not in the
allowlist, and the caller never issues the HTTP request. Default list
covers the launch registries only; env var `PACKAGE_REGISTRY_ALLOWLIST`
overrides.
"""

from __future__ import annotations

import os
from typing import Iterable

DEFAULT_ALLOWLIST: tuple[str, ...] = (
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "registry-1.docker.io",
    "auth.docker.io",
)


def is_allowed(host: str, allowlist: Iterable[str] = DEFAULT_ALLOWLIST) -> bool:
    """Case-insensitive **exact** host match. A subdomain of an allowed
    host does NOT match — that's how `evil.registry.npmjs.org` is kept
    out."""
    if not host:
        return False
    host_lower = host.lower()
    return any(host_lower == allowed.lower() for allowed in allowlist)


def allowlist_from_env() -> tuple[str, ...]:
    """Read `PACKAGE_REGISTRY_ALLOWLIST` as a comma-separated list. Empty
    or unset falls back to `DEFAULT_ALLOWLIST`."""
    raw = os.environ.get("PACKAGE_REGISTRY_ALLOWLIST", "")
    parsed = tuple(h.strip() for h in raw.split(",") if h.strip())
    return parsed or DEFAULT_ALLOWLIST
