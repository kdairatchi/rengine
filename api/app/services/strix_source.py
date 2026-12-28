"""Ticket 41 — Strix source-mode orchestration.

Resolves a Binary's source_repo chip, optionally clones the repo
shallow into a workspace dir, and queues a StrixRun targeted at that
local path. Strix's own target handling (URL vs path vs file) decides
what mode it enters.

Follows the 40b pattern: thin orchestrator above StrixRunService. No
InvestigationPlan dance — the API caller is the approver, and scope
is enforced by the normal BinarySource.confidence + operator approval
UX in the Add Target modal.
"""

from __future__ import annotations

import asyncio
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.retention import MEDIA_ROOT
from shared.logging import get_logger
from shared.models.binary import Binary
from shared.models.binary_source import BinarySource, BinarySourceKind
from shared.models.strix_run import StrixRun


logger = get_logger(__name__)

_CLONE_ROOT = MEDIA_ROOT / "strix_source_clones"
_CLONE_TIMEOUT_SEC = 300


class SourceNotAvailable(Exception):
    """No usable source_repo chip on the binary."""


@dataclass(frozen=True, slots=True)
class ResolvedSource:
    """What the service hands back after resolve + optional clone."""

    source_url: str
    local_path: Path
    cloned: bool  # True if we fetched it, False if it was already local


async def _run_git_clone(url: str, dest: Path) -> tuple[int, str]:
    """Shallow clone; depth=1 is enough for source audit.

    Returns (exit_code, stderr). No shell, URL passed as argv so the
    URL can't be interpreted by sh.
    """
    dest.mkdir(parents=True, exist_ok=True)
    proc = await asyncio.create_subprocess_exec(
        "git",
        "clone",
        "--depth",
        "1",
        "--",
        url,
        str(dest),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_CLONE_TIMEOUT_SEC
        )
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "clone timed out"
    return (
        proc.returncode if proc.returncode is not None else -1,
        stderr.decode(errors="replace"),
    )


class StrixSourceService:
    """Resolve + clone + hand off to StrixRunService."""

    def __init__(
        self,
        session: AsyncSession,
        media_root: Path = MEDIA_ROOT,
    ):
        self.session = session
        self.media_root = media_root

    async def resolve(
        self,
        binary_id: uuid.UUID,
        source_index: int = 0,
    ) -> ResolvedSource:
        """Find the Nth source_repo chip on `binary_id` and make it
        locally available. `source_index=0` picks the first one added."""
        rows = (
            await self.session.execute(
                select(BinarySource)
                .where(BinarySource.binary_id == binary_id)
                .where(BinarySource.kind == BinarySourceKind.SOURCE_REPO.value)
                .order_by(BinarySource.added_at.asc())
            )
        ).scalars().all()
        rows = list(rows)
        if not rows:
            raise SourceNotAvailable(
                f"binary {binary_id} has no source_repo chip"
            )
        if source_index >= len(rows):
            raise SourceNotAvailable(
                f"source index {source_index} out of range"
                f" (binary has {len(rows)} source_repo chip(s))"
            )
        chip = rows[source_index]

        # If the URL looks like a local absolute path, use it as-is.
        if chip.url.startswith("/"):
            p = Path(chip.url)
            if p.exists():
                return ResolvedSource(
                    source_url=chip.url, local_path=p, cloned=False
                )
            raise SourceNotAvailable(
                f"source_repo URL {chip.url} does not exist locally"
            )

        # URL. Shallow-clone into a stable per-binary dir — re-queued
        # scans reuse the clone (git operations are idempotent).
        clone_dir = (
            self.media_root
            / "strix_source_clones"
            / str(binary_id)
            / str(source_index)
        )
        if (clone_dir / ".git").exists():
            logger.info(
                "strix.source: reusing existing clone",
                clone_dir=str(clone_dir),
            )
            return ResolvedSource(
                source_url=chip.url, local_path=clone_dir, cloned=False
            )

        logger.info(
            "strix.source: cloning", url=chip.url, dest=str(clone_dir)
        )
        exit_code, stderr = await _run_git_clone(chip.url, clone_dir)
        if exit_code != 0:
            # Clean up whatever git left behind.
            shutil.rmtree(clone_dir, ignore_errors=True)
            raise SourceNotAvailable(
                f"git clone failed (exit {exit_code}): {stderr[:500]}"
            )
        return ResolvedSource(
            source_url=chip.url, local_path=clone_dir, cloned=True
        )

    async def queue_scan(
        self,
        binary_id: uuid.UUID,
        *,
        source_index: int = 0,
        ai_connection_id: uuid.UUID | None = None,
        project_id: uuid.UUID | None = None,
        max_budget_usd: float = 3.0,
        max_turns: int = 80,
        instruction: str | None = None,
    ) -> tuple[StrixRun, ResolvedSource]:
        """Resolve source → clone if needed → queue the StrixRun."""
        resolved = await self.resolve(binary_id, source_index=source_index)
        # Lazy-import inside the method so test bootstrap can load
        # this module without pulling StrixRunService's AiConnection chain.
        from app.services.strix_run import StrixRunService

        svc = StrixRunService(self.session, self.media_root)
        auto_instruction = instruction or (
            f"Audit the source code under {resolved.local_path} for"
            " security bugs. Focus on injection, auth bypass, SSRF,"
            " insecure deserialization, path traversal, hardcoded"
            " secrets. Do not modify files. Produce findings with"
            " file:line, root cause, impact, and remediation."
        )
        run = await svc.queue(
            target=str(resolved.local_path),
            ai_connection_id=ai_connection_id,
            project_id=project_id,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            instruction=auto_instruction,
            binary_id=binary_id,  # ticket 40c: enables findings bridge
        )
        return run, resolved
