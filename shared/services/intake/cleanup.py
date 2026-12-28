"""Ticket 43 — intake cleanup.

Sweeps stale state so new rows start clean. Non-blocking: runs
in the ingest's background task and writes a summary line. Each
sweep is idempotent.
"""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shared.logging import get_logger


logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class CleanupResult:
    strix_workspaces_removed: int = 0
    strix_clones_removed: int = 0
    stuck_runs_marked_failed: int = 0
    elapsed_ms: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "strix_workspaces_removed": self.strix_workspaces_removed,
            "strix_clones_removed": self.strix_clones_removed,
            "stuck_runs_marked_failed": self.stuck_runs_marked_failed,
            "elapsed_ms": self.elapsed_ms,
            "errors": list(self.errors),
        }


_STRIX_WORKSPACE_AGE_DAYS = 30
_STRIX_CLONE_AGE_DAYS = 14


def _older_than(path: Path, days: int) -> bool:
    """True when path's mtime is older than the given day count.

    Returns False if mtime can't be read — don't delete on an error."""
    try:
        mtime = datetime.fromtimestamp(
            path.stat().st_mtime, tz=timezone.utc
        )
    except OSError:
        return False
    return mtime < datetime.now(timezone.utc) - timedelta(days=days)


class IntakeCleanup:
    """Runs the stale-state sweeps. Instantiate with the media root
    and call `sweep()` — synchronous (works inside Celery's sync workers
    too)."""

    def __init__(self, media_root: Path):
        self.media_root = media_root

    def sweep(self) -> CleanupResult:
        start = time.monotonic()
        errors: list[str] = []
        workspaces = self._sweep_strix_workspaces(errors)
        clones = self._sweep_strix_clones(errors)
        return CleanupResult(
            strix_workspaces_removed=workspaces,
            strix_clones_removed=clones,
            stuck_runs_marked_failed=0,  # DB-side sweep comes in 43b
            elapsed_ms=int((time.monotonic() - start) * 1000),
            errors=errors,
        )

    def _sweep_strix_workspaces(self, errors: list[str]) -> int:
        root = self.media_root / "strix_workspaces"
        if not root.exists():
            return 0
        removed = 0
        for child in root.iterdir():
            if not child.is_dir():
                continue
            if not _older_than(child, _STRIX_WORKSPACE_AGE_DAYS):
                continue
            try:
                shutil.rmtree(child)
                removed += 1
            except OSError as exc:
                errors.append(f"strix_workspace {child.name}: {exc}")
        return removed

    def _sweep_strix_clones(self, errors: list[str]) -> int:
        root = self.media_root / "strix_source_clones"
        if not root.exists():
            return 0
        removed = 0
        # The clone layout is <binary>/<index>/, so iterate two levels
        for binary_dir in root.iterdir():
            if not binary_dir.is_dir():
                continue
            for clone_dir in binary_dir.iterdir():
                if not clone_dir.is_dir():
                    continue
                if not _older_than(clone_dir, _STRIX_CLONE_AGE_DAYS):
                    continue
                try:
                    shutil.rmtree(clone_dir)
                    removed += 1
                except OSError as exc:
                    errors.append(f"strix_clone {clone_dir}: {exc}")
        return removed
