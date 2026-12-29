"""T-100 — noir source-audit orchestration.

Resolves a Binary's source_repo chip, shallow-clones it, and queues a
StrixRun row with provider="noir". The Celery worker (worker/app/tasks/
noir.py) picks it up, runs `noir scan`, and bridges findings into
BinaryFinding rows.

Mirrors api/app/services/strix_source.py line-for-line in resolve/
queue shape. The StrixRun model already has a provider column
(default "strix") specifically so we can share a single row+state
machine across source-audit backends without duplicating the Phase 1
schema work.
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
from shared.models.binary_source import BinarySource, BinarySourceKind
from shared.models.strix_run import StrixRun, StrixRunState
from shared.utils.datetime import utc_now

logger = get_logger(__name__)

_CLONE_TIMEOUT_SEC = 300


class SourceNotAvailable(Exception):
    """No usable source_repo chip on the binary."""


@dataclass(frozen=True, slots=True)
class ResolvedSource:
    source_url: str
    local_path: Path
    cloned: bool


async def _run_git_clone(url: str, dest: Path) -> tuple[int, str]:
    """Shallow clone; depth=1 is enough for source audit."""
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


class NoirSourceService:
    """Resolve + clone + queue a noir StrixRun row."""

    def __init__(
        self,
        session: AsyncSession,
        media_root: Path = MEDIA_ROOT,
    ) -> None:
        self.session = session
        self.media_root = media_root

    async def resolve(
        self, binary_id: uuid.UUID, source_index: int = 0
    ) -> ResolvedSource:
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

        if chip.url.startswith("/"):
            p = Path(chip.url)
            if p.exists():
                return ResolvedSource(
                    source_url=chip.url, local_path=p, cloned=False
                )
            raise SourceNotAvailable(
                f"source_repo URL {chip.url} does not exist locally"
            )

        # Share the clone dir with the Strix source service: both scan
        # the same tree, no reason to clone twice.
        clone_dir = (
            self.media_root
            / "strix_source_clones"
            / str(binary_id)
            / str(source_index)
        )
        if (clone_dir / ".git").exists():
            return ResolvedSource(
                source_url=chip.url, local_path=clone_dir, cloned=False
            )
        exit_code, stderr = await _run_git_clone(chip.url, clone_dir)
        if exit_code != 0:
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
        project_id: uuid.UUID | None = None,
        probe_url: str | None = None,
        passive_scan: bool = True,
    ) -> tuple[StrixRun, ResolvedSource]:
        """Resolve → clone → create a noir-provider StrixRun row + dispatch."""
        resolved = await self.resolve(binary_id, source_index=source_index)
        instruction_bits = [f"noir scan {resolved.local_path}"]
        if passive_scan:
            instruction_bits.append("passive-scan=on")
        if probe_url:
            instruction_bits.append(f"probe-url={probe_url}")

        row = StrixRun(
            target=str(resolved.local_path),
            state=StrixRunState.QUEUED.value,
            ai_connection_id=None,
            project_id=project_id,
            binary_id=binary_id,
            max_budget_usd=0,  # noir is deterministic, no LLM budget
            max_turns=0,
            instruction=" ; ".join(instruction_bits),
            provider="noir",
            created_at=utc_now(),
        )
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row, resolved
