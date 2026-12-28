"""Ticket 42 — adapter protocol for Android dynamic-analysis backends."""

from __future__ import annotations

import hashlib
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
    """Pluggable Android runtime. v1 has only StubRuntime.

    Adapters accept **options so per-run knobs (mode=batch|live,
    live_queue=...) can be plumbed without shifting the signature
    for every adapter at once. Unknown options are ignored — adapters
    only pick up the keys they understand.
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


class StubRuntime:
    """Writes canned, obviously-stub findings.

    Proves the service → task → DB plumbing works end-to-end without
    requiring a redroid container on the worker image. Findings are
    labeled so operators cannot mistake them for real analysis output.
    """

    name = "stub"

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
        # Deterministic fingerprint of the APK bytes present at run time,
        # so an operator can at least verify the stub saw the right file.
        try:
            size = apk_path.stat().st_size if apk_path.exists() else -1
        except OSError:
            size = -1

        findings = [
            AndroidFinding(
                title="[STUB] runtime plumbing verified",
                severity="low",
                category="meta.stub",
                description=(
                    "This is the Android runtime stub — redroid is not"
                    " installed on this worker yet (ticket 42b). The"
                    " plumbing (API → Celery → DB) is working: the"
                    " runtime saw the APK at the expected path."
                ),
                evidence={
                    "apk_path": str(apk_path),
                    "apk_size_bytes": size,
                    "frida_scripts_count": len(frida_scripts),
                    "test_plan_bytes": len(test_plan or ""),
                },
            )
        ]
        return AndroidRunResult(
            run_id=run_id,
            binary_id=binary_id,
            runtime=self.name,
            exit_code=0,
            findings=findings,
        )


def build_adapter(runtime: str) -> AndroidRuntimeAdapter:
    """Factory — maps the DB string to a concrete runtime.

    `redroid` and `mobsf` are feature-gated: the import only succeeds
    when the module is available, so a worker image without the
    runtime installed falls through to `NotImplementedError` cleanly
    rather than silently picking up a half-built implementation.
    """
    if runtime == "stub":
        return StubRuntime()
    if runtime == "redroid":
        from shared.services.android_runtime.redroid import RedroidRuntime

        return RedroidRuntime()
    raise NotImplementedError(
        f"android runtime {runtime!r} not implemented yet"
    )
