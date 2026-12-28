"""AI provider adapter base — for prompt-shaped invocations.

Sits beside ContainerArtifactProvider in stages/artifact_analysis/providers/.
The two share the stock ArtifactProvider Protocol (capability_name,
supports(kind), run(blob, scan_ctx)); the difference is read-side —
an AI provider owns credential_ref resolution via AiConnection and
a subprocess invocation whose stdin receives blob content.

No new ABC. The base class here is a convenience mixin — concrete
providers (fabric, vulnhuntr, strix) subclass to get credential
resolution and subprocess plumbing shared between them.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from shared.definitions.artifacts import ArtifactKind


logger = logging.getLogger(__name__)


# Local model — the adapter doesn't import from shared.models.ai at
# module load so the stage can import the adapter without pulling
# the AI domain's SQLModel tables into every artifact-analysis path.


@dataclass(frozen=True, slots=True)
class CredentialBundle:
    """What the adapter resolved from an AiConnection row at run time.
    Passed by value into subprocess env/args so the pack never holds
    the raw key in its own state."""

    provider: str          # "openai", "anthropic", "openai_compatible", ...
    model: str             # the model id to use ("gpt-4o-mini", "claude-sonnet-4-5", …)
    api_key: str           # decrypted key, resolved from AiConnection
    base_url: str | None   # for OPENAI_COMPATIBLE / local LM Studio / Ollama


def resolve_credential_sync(session, credential_ref) -> CredentialBundle | None:
    """Resolve an AiConnection row to a CredentialBundle, using the
    sync session the worker already has open. Mirrors the exact
    pattern in `api.app.services.strix_run._load_connection_sync`
    (same `try_decrypt`, same field names).

    Returns None when credential_ref is None. Raises ValueError when
    the row is missing or the key cannot be decrypted.
    """
    if credential_ref is None:
        return None

    from sqlmodel import select

    from shared.models.ai import AiConnection
    from shared.services.scan_resolve import try_decrypt

    row = session.execute(
        select(AiConnection).where(AiConnection.id == credential_ref)
    ).scalars().first()
    if row is None:
        raise ValueError(f"credential_ref {credential_ref} not found")
    api_key = try_decrypt(row.api_key_encrypted) or ""
    if not api_key:
        raise ValueError(
            f"credential_ref {credential_ref} ({row.provider}) "
            "has no decryptable key"
        )
    return CredentialBundle(
        provider=str(row.provider),
        model=row.model or "",
        api_key=api_key,
        base_url=row.base_url,
    )


@dataclass
class AIProviderRunResult:
    """What a provider's _run_sync returns. The container adapter
    wraps this in the findings list the stage expects."""

    findings: list[dict]
    exit_code: int
    duration_ms: int
    log_tail: str
    container_name: str | None
    error: str | None = None


def run_subprocess_with_stdin(
    *,
    argv: list[str],
    stdin_bytes: bytes,
    env: dict[str, str] | None,
    timeout_s: int,
    label: str,
) -> tuple[int, bytes, bytes, int]:
    """Run a subprocess with piped stdin + stdout + stderr, enforce
    a hard timeout, return (exit_code, stdout, stderr, duration_ms).

    Kills the process group on timeout so a wedged `docker run`
    doesn't orphan the container — the caller is responsible for
    docker's own container cleanup via --rm.
    """
    import os
    import signal

    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            preexec_fn=os.setsid,
        )
    except FileNotFoundError as exc:
        return (
            127,
            b"",
            f"command not found: {argv[0]}: {exc}".encode(),
            int((time.monotonic() - started) * 1000),
        )

    try:
        stdout, stderr = proc.communicate(
            input=stdin_bytes, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        logger.warning("subprocess timeout: %s after %ds", label, timeout_s)
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        return (
            124,
            stdout or b"",
            (stderr or b"") + f"\n[timeout after {timeout_s}s]".encode(),
            int((time.monotonic() - started) * 1000),
        )

    return (
        proc.returncode,
        stdout or b"",
        stderr or b"",
        int((time.monotonic() - started) * 1000),
    )


def docker_available() -> bool:
    """True when docker is on $PATH — AI providers skip gracefully
    without it so tests on non-docker boxes don't fail."""
    return shutil.which("docker") is not None


def make_ai_container_name(capability: str) -> str:
    """Scan-container names carry the `rengine-scan--` prefix so
    stop-all can find them. Shape: rengine-scan--<cap>--<short-uuid>.
    Shared with ContainerArtifactProvider."""
    import secrets

    return f"rengine-scan--{capability}--{secrets.token_hex(4)}"
