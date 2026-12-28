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

import os
import tempfile
from pathlib import Path

from shared.logging import get_logger
from shared.services.android_runtime.adapter import (
    AndroidFinding,
    AndroidRunResult,
)
from shared.services.android_runtime.container import RedroidContainer
from shared.services.android_runtime.frida_scripts import (
    CATALOG as FRIDA_CATALOG,
    resolve_scripts,
)
from shared.services.android_runtime.frida_server import (
    FridaProvisionError,
    FridaProvisioner,
)
from shared.services.android_runtime.frida_stream import (
    FridaStreamError,
    FridaStreamRunner,
    FridaStreamUnavailable,
    StreamMode,
    _parse_mode,
    messages_to_findings,
)


logger = get_logger(__name__)


_IMAGE = os.environ.get(
    "REDROID_IMAGE", "redroid/redroid:11.0.0_64only-latest"
)
_CONTAINER_BUDGET_SEC = int(os.environ.get("REDROID_BUDGET_SEC", "300"))
_BOOT_TIMEOUT_SEC = float(os.environ.get("REDROID_BOOT_TIMEOUT_SEC", "180"))
_PROVISION_FRIDA = os.environ.get(
    "FRIDA_SERVER_PROVISION", ""
).strip() in {"1", "true", "TRUE", "yes"}
# Default mode for this worker. Per-run override lands via **options
# so AndroidRuntimeAdapter stays backwards-compatible.
_DEFAULT_MODE = _parse_mode(os.environ.get("ANDROID_RUN_MODE"))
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
        **options,
    ) -> AndroidRunResult:
        """Options (all optional):
          mode: "batch" | "live" — per-run override of the worker's
                ANDROID_RUN_MODE env default.
          live_queue: asyncio.Queue — in live mode, each incoming
                frida message is pushed onto this queue so the caller
                (CLI "follow", SSE route, etc.) can consume in real
                time. Final-batch findings still come back in the
                result for the DB row.
          project_id: str — when set, each live message is ALSO
                broadcast on the stock project:<project_id> SSE
                channel so browser subscribers see the stream.
                Passing this implicitly flips the default mode to
                LIVE unless the caller overrides.
        """
        self._project_id = options.get("project_id")
        explicit_mode = options.get("mode")
        if explicit_mode is not None:
            self._run_mode: StreamMode = _parse_mode(explicit_mode)
        elif self._project_id:
            # Having an SSE audience without LIVE would publish nothing.
            self._run_mode = StreamMode.LIVE
        else:
            self._run_mode = _DEFAULT_MODE
        self._live_queue = options.get("live_queue")
        self._run_id = run_id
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

        ctl = RedroidContainer(
            image=_IMAGE,
            container_name=f"strix-redroid-{run_id[:8]}",
            boot_timeout_sec=_BOOT_TIMEOUT_SEC,
        )
        events: list[dict] = []
        stderr = ""
        findings: list[AndroidFinding] = []
        exit_code = 0

        try:
            await ctl.start()
            events.extend(ctl.drain_events())
            # Wait for the guest OS to finish booting before any adb
            # install/exec — this was the race the stub had.
            await ctl.wait_ready()
            events.extend(ctl.drain_events())
            try:
                await self._adb_install(ctl, apk_path)
                events.extend(ctl.drain_events())
                if _PROVISION_FRIDA:
                    await self._provision_frida(ctl, events)
                findings = await self._run_scripts(ctl, scripts, test_plan)
                events.extend(ctl.drain_events())
            finally:
                # Capture a tail of docker logs before we tear down —
                # operators need something to look at when a run fails
                # mid-flight. Best-effort.
                try:
                    stderr = (await ctl.logs(tail=200))[-2000:]
                except Exception:  # noqa: BLE001
                    pass
                await ctl.stop()
                events.extend(ctl.drain_events())
        except Exception as exc:
            logger.exception("redroid: run failed")
            events.extend(ctl.drain_events())
            # Ensure stop is called even if start/wait_ready raised.
            await ctl.stop()
            events.extend(ctl.drain_events())
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=1,
                findings=[
                    AndroidFinding(
                        title="[REDROID LIFECYCLE] run aborted",
                        severity="info",
                        category="meta.redroid_lifecycle",
                        description=(
                            f"redroid run failed: {exc}. See evidence.events"
                            " for the phase that tripped."
                        ),
                        evidence={"events": events},
                    )
                ],
                stderr=(f"redroid run failed: {exc}\n{stderr}")[:2000],
            )

        if unknown:
            stderr = (f"unknown scripts skipped: {unknown}\n{stderr}")[:2000]
        # Tack a lifecycle breadcrumb onto the last finding so operators
        # can see start/ready/stop even on a clean run without stirring
        # the schema. (5c will write events to result_json directly.)
        if findings:
            findings[-1].evidence.setdefault("events", events)
        return AndroidRunResult(
            run_id=run_id,
            binary_id=binary_id,
            runtime=self.name,
            exit_code=exit_code,
            findings=findings,
            stderr=stderr,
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

    # --- helpers -------------------------------------------------

    async def _provision_frida(
        self, ctl: RedroidContainer, events: list[dict]
    ) -> None:
        """Push + start a matching frida-server. Records a lifecycle
        event. Raises on failure — the caller's except block turns it
        into a LIFECYCLE finding."""
        provisioner = FridaProvisioner(ctl)
        try:
            result = await provisioner.ensure_running()
        except FridaProvisionError as exc:
            events.append(
                {
                    "phase": "frida_provision",
                    "ok": False,
                    "detail": f"{exc.code}: {exc.detail}",
                }
            )
            events.extend(ctl.drain_events())
            raise
        events.append(
            {
                "phase": "frida_provision",
                "ok": True,
                "detail": (
                    f"frida-server {result.version} on abi={result.abi}"
                    f" pid={result.pid} via {result.source}"
                ),
            }
        )
        events.extend(ctl.drain_events())

    async def _adb_install(
        self, ctl: RedroidContainer, apk_path: Path
    ) -> None:
        dest = f"/tmp/{apk_path.name}"
        await ctl.copy_in(apk_path, dest)
        rc, _, err = await ctl.adb(["install", "-r", dest], timeout=120)
        if rc != 0:
            raise RuntimeError(f"adb install failed: {err[:400]}")

    async def _run_scripts(
        self,
        ctl: RedroidContainer,
        scripts: list,
        test_plan: str | None,
    ) -> list[AndroidFinding]:
        """Run each script through the stream runner, collect send()
        messages, tail logcat, convert to AndroidFindings."""
        if not scripts:
            return []

        pkg = await self._detect_last_installed_package(ctl)
        if pkg is None:
            return [
                AndroidFinding(
                    title="[frida] BLOCKED — no third-party package installed",
                    severity="info",
                    category="meta.frida_blocked",
                    description=(
                        "Could not detect the installed APK's package "
                        "name via `pm list packages -3`. The APK "
                        "install step may have failed silently."
                    ),
                    evidence={},
                )
            ]

        slice_sec = max(5.0, _CONTAINER_BUDGET_SEC / max(1, len(scripts)))
        runner = FridaStreamRunner(
            ctl,
            budget_sec=slice_sec,
            mode=getattr(self, "_run_mode", _DEFAULT_MODE),
            live_queue=getattr(self, "_live_queue", None),
            project_id=getattr(self, "_project_id", None),
            run_id=getattr(self, "_run_id", None),
        )

        # Preflight python3+frida inside the container ONCE for the
        # whole batch — not per script.
        try:
            await runner.preflight()
        except FridaStreamUnavailable as exc:
            return [
                AndroidFinding(
                    title="[frida] BLOCKED — worker deps missing",
                    severity="info",
                    category="meta.frida_blocked",
                    description=(
                        "python3 + frida-python are not available "
                        "inside the redroid container; cannot run "
                        f"scripts. ({exc.detail})"
                    ),
                    evidence={"code": exc.code},
                )
            ]

        host_tmp = Path(
            tempfile.mkdtemp(prefix="rengine-frida-")
        )
        try:
            harness_path = await runner.ensure_harness(host_tmp)
            all_findings: list[AndroidFinding] = []
            for s in scripts:
                try:
                    result = await runner.run_script(
                        script_name=s.name,
                        script_source=s.source,
                        package_name=pkg,
                        host_tmpdir=host_tmp,
                        harness_in_container=harness_path,
                    )
                except FridaStreamError as exc:
                    all_findings.append(
                        AndroidFinding(
                            title=f"[frida] {s.name} — runner error",
                            severity="low",
                            category="meta.frida_runner_error",
                            description=exc.detail,
                            evidence={"code": exc.code},
                        )
                    )
                    continue
                logcat = await runner.collect_logcat()
                all_findings.extend(
                    messages_to_findings(
                        script_name=s.name,
                        messages=result.messages,
                        errors=result.errors,
                        logcat_tail=logcat,
                    )
                )
            return all_findings
        finally:
            # Scrub the host tmpdir — harness copies live only for
            # the length of the run.
            try:
                import shutil as _shutil

                _shutil.rmtree(host_tmp, ignore_errors=True)
            except Exception:  # noqa: BLE001
                pass

    async def _detect_last_installed_package(
        self, ctl: RedroidContainer
    ) -> str | None:
        """`pm list packages -3` returns third-party packages. With
        `-i` it also returns the installer; we just need the
        package name. Picks the FIRST third-party entry — in the
        single-APK-per-run flow that's the APK we just installed."""
        rc, out, _ = await ctl.adb(
            ["shell", "pm", "list", "packages", "-3"], timeout=15
        )
        if rc != 0:
            return None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                return line[len("package:") :].strip()
        return None
