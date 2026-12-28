"""Ticket 42 — adapter protocol for Android dynamic-analysis backends."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True, slots=True)
class AndroidFinding:
    """A single dynamic-analysis observation."""

    title: str
    severity: str  # low | medium | high | critical | unknown
    category: str  # e.g. "network.cleartext", "ipc.exported", "storage.sqlite"
    description: str | None = None
    evidence: dict = field(default_factory=dict)
    observed_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AndroidRunResult:
    """What an adapter hands back after a run."""

    run_id: str
    binary_id: str
    runtime: str
    exit_code: int
    findings: list[AndroidFinding]
    stderr: str = ""
    finished_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class AndroidRuntimeAdapter(Protocol):
    """Pluggable Android runtime.

    Adapters accept **options so per-run knobs (mode=batch|live,
    live_queue=..., project_id=..., run_id=...) can be plumbed
    without shifting the signature for every adapter at once. Unknown
    options are ignored — adapters only pick up the keys they understand.
    """

    name: str

    async def run(
        self,
        *,
        run_id: str,
        binary_id: str,
        apk_path: Path,
        frida_scripts: list[str],
        test_plan: str | None,
        **options,
    ) -> AndroidRunResult:
        ...


def build_adapter(runtime: str) -> AndroidRuntimeAdapter:
    """Factory — maps the DB string to a concrete runtime.

    Only runtimes that run REAL analysis are exposed. A worker image
    without the runtime installed raises `NotImplementedError` at
    build time so a half-built environment cannot silently emit
    pretend findings.
    """
    if runtime == "redroid":
        from shared.services.android_runtime.redroid import RedroidRuntime

        return RedroidRuntime()
    if runtime == "mobsf":
        from shared.services.android_runtime.mobsf import (
            MobSFRuntime,
            enabled as _mobsf_enabled,
        )

        if not _mobsf_enabled():
            raise NotImplementedError(
                "mobsf runtime is gated behind MOBSF_URL + MOBSF_API_KEY; "
                "set both on the worker to enable it."
            )
        return MobSFRuntime()
    raise NotImplementedError(
        f"android runtime {runtime!r} is not available on this worker"
    )
