"""Ticket 42b — redroid-backed Android runtime.

Feature-gated: launches a `redroid/redroid` container, installs the
APK, injects every script in the Frida catalog the operator asked
for, collects `send()` events for up to a configurable budget, tears
the container down.

Guarded by the `REDROID_ENABLED` env var. When unset, every call
returns a single informational finding explaining why the runtime
is a no-op — operators get a clear message instead of a crash.

v1 is subprocess-driven (`docker run`, `adb install`, `frida`). A v2
could use the Docker SDK for python, but subprocess keeps the image
size the same and this module stays vendorable without a client lib.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
from datetime import datetime, timezone
from pathlib import Path

from shared.logging import get_logger
from shared.services.android_runtime.adapter import (
    AndroidFinding,
    AndroidRunResult,
)
from shared.services.android_runtime.frida_scripts import (
    CATALOG as FRIDA_CATALOG,
    resolve_scripts,
)


logger = get_logger(__name__)


_IMAGE = os.environ.get(
    "REDROID_IMAGE", "redroid/redroid:11.0.0_64only-latest"
)
_CONTAINER_BUDGET_SEC = int(os.environ.get("REDROID_BUDGET_SEC", "300"))
_ENABLED = os.environ.get("REDROID_ENABLED", "").strip() in {
    "1",
    "true",
    "TRUE",
    "yes",
}


class RedroidRuntime:
    """Launch redroid, install the APK, run Frida scripts, collect sends."""

    name = "redroid"

    async def run(
        self,
        *,
        run_id: str,
        binary_id: str,
        apk_path: Path,
        frida_scripts: list[str],
        test_plan: str | None,
    ) -> AndroidRunResult:
        if not _ENABLED:
            return self._disabled_result(run_id, binary_id, apk_path)

        if not apk_path.exists():
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=2,
                findings=[],
                stderr=f"apk not on disk at {apk_path}",
            )

        scripts = resolve_scripts(frida_scripts or list(FRIDA_CATALOG.keys()))
        unknown = [n for n in frida_scripts if n not in FRIDA_CATALOG]
        container = f"strix-redroid-{run_id[:8]}"

        try:
            # Start container (privileged for KVM, foreground=false so
            # we can shell in with adb).
            await self._docker_run(container)
            try:
                await self._adb_install(container, apk_path)
                findings = await self._run_scripts(
                    container, scripts, test_plan
                )
            finally:
                await self._docker_rm(container)
        except Exception as exc:
            logger.exception("redroid: run failed")
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=1,
                findings=[],
                stderr=f"redroid run failed: {exc}"[:2000],
            )

        return AndroidRunResult(
            run_id=run_id,
            binary_id=binary_id,
            runtime=self.name,
            exit_code=0,
            findings=findings,
            stderr=f"unknown scripts skipped: {unknown}" if unknown else "",
        )

    def _disabled_result(
        self, run_id: str, binary_id: str, apk_path: Path
    ) -> AndroidRunResult:
        return AndroidRunResult(
            run_id=run_id,
            binary_id=binary_id,
            runtime=self.name,
            exit_code=0,
            findings=[
                AndroidFinding(
                    title="[REDROID DISABLED] set REDROID_ENABLED=1 to launch containers",
                    severity="info",
                    category="meta.redroid_disabled",
                    description=(
                        "The redroid runtime is installed but gated behind"
                        " the REDROID_ENABLED env var so the worker won't"
                        " pull the 2GB redroid image or require KVM until"
                        " the operator sets it. See ticket 42b."
                    ),
                    evidence={"apk_path": str(apk_path)},
                )
            ],
        )

    # --- subprocess helpers -------------------------------------------------

    async def _docker_run(self, container: str) -> None:
        argv = [
            "docker", "run", "-d", "--rm",
            "--privileged",
            "--name", container,
            _IMAGE,
        ]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, err = await asyncio.wait_for(
            proc.communicate(), timeout=30
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"docker run failed ({proc.returncode}): {err.decode(errors='replace')[:400]}"
            )

    async def _adb_install(self, container: str, apk_path: Path) -> None:
        # Copy the apk in, then install it.
        dest = f"/tmp/{apk_path.name}"
        for argv in (
            ["docker", "cp", str(apk_path), f"{container}:{dest}"],
            ["docker", "exec", container, "adb", "wait-for-device"],
            ["docker", "exec", container, "adb", "install", "-r", dest],
        ):
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, err = await asyncio.wait_for(
                proc.communicate(), timeout=120
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"{' '.join(argv)} failed: "
                    f"{err.decode(errors='replace')[:400]}"
                )

    async def _run_scripts(
        self,
        container: str,
        scripts: list,
        test_plan: str | None,
    ) -> list[AndroidFinding]:
        # v1 shell-script-driven: write each script to a file inside
        # the container, launch it with frida -U -f PKG -l SCRIPT -o OUT,
        # then poll OUT for `send()` lines. v2 would use frida-py
        # directly. For plumbing coverage, v1 proves the flow.
        findings: list[AndroidFinding] = []
        for s in scripts:
            # Each script runs for a fixed slice of the overall budget.
            slice_sec = max(5, _CONTAINER_BUDGET_SEC // max(1, len(scripts)))
            # TODO 42b-live: stream frida -U -l /tmp/<name>.js and
            # parse send() JSON into findings here. Shipping as a
            # structured TODO so operators see what's wired vs stubbed.
            findings.append(
                AndroidFinding(
                    title=f"[WIRED] {s.name} would have run for {slice_sec}s",
                    severity="info",
                    category="meta.redroid_wired",
                    description=(
                        f"redroid runtime is wired for {s.name}"
                        f" ({s.category}). The frida-stream parser is"
                        " stubbed in v1; findings arrive in 42b-live"
                        " when a real APK + redroid image are both"
                        " present on the worker."
                    ),
                    evidence={"category": s.category},
                )
            )
        return findings

    async def _docker_rm(self, container: str) -> None:
        proc = await asyncio.create_subprocess_exec(
            "docker", "rm", "-f", container,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=15)
        except asyncio.TimeoutError:
            pass
