"""Redroid container lifecycle.

[sidecar-ok: new module in an already-existing service package; extracts
the start/stop/logs/status plumbing from redroid.py so one class owns
the container lifetime and the main runtime stays about scripting.
Nothing changes about how AndroidRun is written; the controller just
emits structured events the caller puts into result_json.]

Scope — ONE container at a time:
    start        docker run -d --rm --privileged <image> --name <name>
    wait_ready   poll `adb wait-for-device` + `getprop sys.boot_completed`
                 until 1 or budget_sec elapses
    adb          `docker exec <name> adb <args>` (lists only, no shell)
    logs         tail of `docker logs --tail=N <name>`, used for the
                 AndroidRun stderr_tail on failure
    status       {state, container, started_at, boot_completed, exit_code}
    stop         docker rm -f <name>, idempotent

Events (dicts, timestamped) are appended to an in-memory log the caller
reads with `drain_events()` after each phase, then persists on the
AndroidRun row. Keeps the controller agnostic of the DB session.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---- host-support preflight ------------------------------------------------
# redroid needs host-side Android kernel support — specifically, the `binder`
# driver (Google out-of-tree module) + its /dev node or a binderfs mount.
# Most managed VPS kernels ship without it, so wait_ready's 180s timeout
# would be the only signal that redroid simply can't run here.  The
# preflight distinguishes "host can't run redroid" from "guest booted slow"
# BEFORE we even start the container.
_BINDER_MODULE_PATH = Path("/proc/modules")
_BINDER_FS_PATH = Path("/proc/filesystems")
_BINDER_DEV_PATH = Path("/dev/binder")
# Second device that newer host kernels expose when binder is built-in.
_BINDER_FS_DEV = Path("/dev/binderfs")


@dataclass
class HostCheck:
    """Structured answer to 'can this host run redroid at all'.

    `ok` is the single boolean the caller gates on. `signals` is the
    *reason* — one entry per probe, so operators can see which check
    passed and which didn't.
    """

    ok: bool
    signals: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    message: str = ""


def host_check(
    *,
    skip_env_var: str = "REDROID_SKIP_PREFLIGHT",
) -> HostCheck:
    """Probe the host for Android/binder kernel support.

    Returns HostCheck.ok=True when at least one positive signal is
    found. Operators can bypass the check by setting
    `REDROID_SKIP_PREFLIGHT=1` — useful for an exotic host where the
    probe is wrong but the kernel actually has binder.
    """
    if os.environ.get(skip_env_var, "").strip() in {"1", "true", "TRUE", "yes"}:
        return HostCheck(
            ok=True,
            signals=["preflight skipped via env"],
            message="REDROID_SKIP_PREFLIGHT=1 — host check bypassed",
        )

    signals: list[str] = []
    missing: list[str] = []

    # /dev/binder is the clearest signal: character device exists → driver
    # loaded. Works whether binder is a module or built-in.
    if _BINDER_DEV_PATH.exists():
        signals.append(f"found {_BINDER_DEV_PATH}")
    elif _BINDER_FS_DEV.exists():
        signals.append(f"found {_BINDER_FS_DEV}")
    else:
        missing.append("no /dev/binder or /dev/binderfs")

    # Module list — reflects host kernel modules even from inside a
    # non-pid-namespaced container, which is the usual worker shape.
    try:
        if _BINDER_MODULE_PATH.exists():
            text = _BINDER_MODULE_PATH.read_text(errors="replace")
            if any(
                line.split(" ", 1)[0] in ("binder_linux", "binder")
                for line in text.splitlines()
            ):
                signals.append("binder in /proc/modules")
    except OSError:
        pass  # non-fatal, we still have dev/filesystems checks

    # Built-in binder shows up in /proc/filesystems.
    try:
        if _BINDER_FS_PATH.exists():
            fs_text = _BINDER_FS_PATH.read_text(errors="replace")
            if "\tbinder" in fs_text:
                signals.append("binder in /proc/filesystems")
    except OSError:
        pass

    ok = len(signals) > 0
    if ok:
        message = f"redroid can run here ({', '.join(signals)})"
    else:
        missing.append("no binder module, no binder filesystem")
        message = (
            "host kernel is missing binder support — redroid will not boot. "
            "On a managed VPS this usually means the kernel wasn't built with "
            "CONFIG_ANDROID_BINDER_IPC. Rebuild the kernel, use a bare-metal "
            "host, or set REDROID_SKIP_PREFLIGHT=1 if you know the probe is "
            "wrong for this host."
        )
    return HostCheck(ok=ok, signals=signals, missing=missing, message=message)


@dataclass
class LifecycleEvent:
    phase: str  # start | wait_ready | adb | logs | stop | error
    ok: bool
    at: datetime = field(default_factory=_now)
    detail: str = ""


@dataclass
class ContainerStatus:
    """Snapshot of what the controller knows about the container."""

    name: str
    state: str  # unstarted | starting | ready | stopping | stopped | error
    started_at: datetime | None = None
    boot_completed_at: datetime | None = None
    exit_code: int | None = None
    last_error: str = ""


class RedroidContainer:
    """Lifecycle wrapper around one `redroid/redroid` container."""

    def __init__(
        self,
        *,
        image: str,
        container_name: str | None = None,
        start_timeout_sec: float = 30.0,
        boot_timeout_sec: float = 180.0,
        skip_host_check: bool = False,
    ) -> None:
        self._image = image
        self._name = (
            container_name
            or f"strix-redroid-{uuid.uuid4().hex[:8]}"
        )
        self._start_timeout = start_timeout_sec
        self._boot_timeout = boot_timeout_sec
        self._skip_host_check = skip_host_check
        self._status = ContainerStatus(name=self._name, state="unstarted")
        self._events: list[LifecycleEvent] = []

    # ---- public ----
    @property
    def name(self) -> str:
        return self._name

    def status(self) -> ContainerStatus:
        return self._status

    def drain_events(self) -> list[dict]:
        """Hand out and clear buffered events. Returned shape is JSON-ready
        for result_json. The controller keeps no state the caller lost."""
        out = [
            {
                "phase": e.phase,
                "ok": e.ok,
                "at": e.at.isoformat(),
                "detail": e.detail,
            }
            for e in self._events
        ]
        self._events.clear()
        return out

    async def start(self) -> None:
        if not self._skip_host_check:
            hc = host_check()
            self._record(
                "preflight",
                ok=hc.ok,
                detail=hc.message,
            )
            if not hc.ok:
                self._status.state = "error"
                self._status.last_error = hc.message
                raise RuntimeError(hc.message)
        self._status.state = "starting"
        argv = [
            "docker", "run", "-d", "--rm",
            "--privileged",
            "--name", self._name,
            self._image,
        ]
        rc, _, err = await self._exec(argv, timeout=self._start_timeout)
        if rc != 0:
            self._status.state = "error"
            self._status.last_error = err[:400]
            self._record("start", ok=False, detail=f"rc={rc} err={err[:200]}")
            raise RuntimeError(f"docker run failed ({rc}): {err[:400]}")
        self._status.started_at = _now()
        self._record("start", ok=True, detail=self._image)

    async def wait_ready(self) -> None:
        """Poll until adb reports boot_completed=1 or budget runs out."""
        deadline = time.monotonic() + self._boot_timeout
        # First, device presence.
        rc, _, err = await self._adb(
            ["wait-for-device"],
            timeout=max(5, self._boot_timeout / 3),
        )
        if rc != 0:
            self._record("wait_ready", ok=False, detail=f"adb wait: {err[:200]}")
            self._status.state = "error"
            self._status.last_error = err[:400]
            raise RuntimeError(f"adb wait-for-device failed: {err[:200]}")

        # Then poll boot_completed. redroid takes 20–60s to come up on
        # a warm host; cap retries by wall clock, not count.
        while time.monotonic() < deadline:
            rc, out, _ = await self._adb(
                ["shell", "getprop", "sys.boot_completed"], timeout=10
            )
            if rc == 0 and out.strip() == "1":
                self._status.boot_completed_at = _now()
                self._status.state = "ready"
                self._record("wait_ready", ok=True, detail="boot_completed")
                return
            await asyncio.sleep(2)

        self._status.state = "error"
        self._status.last_error = "boot_completed never reached 1"
        self._record("wait_ready", ok=False, detail="boot timeout")
        raise RuntimeError(
            f"redroid did not report sys.boot_completed within "
            f"{self._boot_timeout}s"
        )

    async def copy_in(self, src: Path, dest: str) -> None:
        argv = ["docker", "cp", str(src), f"{self._name}:{dest}"]
        rc, _, err = await self._exec(argv, timeout=120)
        if rc != 0:
            self._record("adb", ok=False, detail=f"docker cp: {err[:200]}")
            raise RuntimeError(f"docker cp failed: {err[:200]}")
        self._record("adb", ok=True, detail=f"cp {src.name} -> {dest}")

    async def adb(
        self, args: list[str], *, timeout: float = 60.0
    ) -> tuple[int, str, str]:
        """Run `adb <args>` inside the container. Returns (rc, stdout, stderr)
        — the caller decides whether a nonzero rc is fatal."""
        rc, out, err = await self._adb(args, timeout=timeout)
        self._record(
            "adb",
            ok=(rc == 0),
            detail=f"adb {' '.join(args)[:120]} rc={rc}",
        )
        return rc, out, err

    async def logs(self, tail: int = 200) -> str:
        argv = [
            "docker", "logs", f"--tail={int(tail)}", self._name,
        ]
        rc, out, err = await self._exec(argv, timeout=15)
        text = out if rc == 0 else err
        self._record("logs", ok=(rc == 0), detail=f"tail={tail} rc={rc}")
        return text

    async def stop(self) -> None:
        self._status.state = "stopping"
        argv = ["docker", "rm", "-f", self._name]
        rc, _, err = await self._exec(argv, timeout=15)
        self._status.state = "stopped" if rc == 0 else "error"
        if rc != 0:
            self._status.last_error = err[:400]
            self._record("stop", ok=False, detail=f"rc={rc} err={err[:200]}")
            # stop is best-effort; callers don't raise here
            return
        self._record("stop", ok=True, detail="")

    # ---- internals ----

    async def _adb(
        self, args: list[str], *, timeout: float
    ) -> tuple[int, str, str]:
        return await self._exec(
            ["docker", "exec", self._name, "adb", *args],
            timeout=timeout,
        )

    async def _exec(
        self, argv: list[str], *, timeout: float
    ) -> tuple[int, str, str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            return 127, "", f"launch failed: {exc}"
        try:
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                pass
            return 124, "", f"timed out after {timeout}s"
        return (
            proc.returncode or 0,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
        )

    def _record(self, phase: str, *, ok: bool, detail: str) -> None:
        self._events.append(LifecycleEvent(phase=phase, ok=ok, detail=detail))
