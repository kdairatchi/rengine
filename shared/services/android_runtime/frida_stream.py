"""Frida stream parser + logcat capture (lane 5c).

[sidecar-ok: new module in the android_runtime service package; owns
the `frida -U -l SCRIPT` subprocess invocation and send()-message
parsing so 5a's lifecycle controller and 5b's frida-server provisioner
stay single-purpose. Not a parallel runtime — all three plug through
the same RedroidContainer.]

Flow per script:

    1. docker cp the user's frida script into the container
    2. docker cp a tiny in-container harness (frida-python driver)
    3. docker exec python3 harness.py <pkg> <script> <out.json> <budget>
    4. docker cp the result file back onto the host
    5. parse each entry → AndroidFinding
    6. tail logcat with `adb logcat -d` so operators see guest-side
       stderr alongside the frida events

Why a harness + frida-python instead of parsing `frida` CLI stdout:
the CLI is a REPL. In non-interactive mode it still blocks on stdin
and the quiet-mode message serialisation is JSON-but-prefixed. A tiny
frida-python driver is less code and produces cleanly-typed JSON.

Required on the worker image (or inside the redroid container, since
docker exec runs there): python3 + frida + frida-tools. On a worker
without them, `FridaStreamRunner.run` raises FridaStreamUnavailable
and the caller emits a BLOCKED-style AndroidFinding instead of
crashing the whole redroid run.
"""

from __future__ import annotations

import asyncio
import json
import shlex
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path

from shared.services.android_runtime.adapter import AndroidFinding
from shared.services.android_runtime.container import RedroidContainer


class StreamMode(StrEnum):
    """Which delivery shape the caller wants.

    BATCH = the harness collects every send() for the whole budget,
            dumps one JSON file at the end. Lowest overhead. What
            lane 5c shipped.

    LIVE  = the harness emits one JSON message per line to stdout AND
            appends to a log file inside the container. The runner
            tails the log file via a second `docker exec tail -F` and
            pushes each line onto an asyncio.Queue the caller drains.
            Partial results visible as they happen; the final batch
            is still gathered at the end for the DB row.

    Operators pick per-run via AndroidRun.runtime_options.mode (UI)
    or the ANDROID_RUN_MODE env var (CLI / worker default).
    """

    BATCH = "batch"
    LIVE = "live"


def _parse_mode(raw: str | None) -> StreamMode:
    if not raw:
        return StreamMode.BATCH
    try:
        return StreamMode(raw.lower())
    except ValueError:
        return StreamMode.BATCH


# Per-script wall-clock cap. Overall run budget stays in the caller.
_DEFAULT_SCRIPT_BUDGET_SEC: float = 60.0
_LOGCAT_TAIL_LINES: int = 500
# Cap on individual message bodies the harness returns — a buggy
# script could send() enormous payloads; we clip to keep the DB row
# finite.
_MAX_MESSAGE_CHARS: int = 32 * 1024


# The in-container harness. Written to disk at worker-startup and
# docker-cp'd each run (keeps the module standalone — the operator's
# redroid image doesn't need to be rebuilt to pick up changes here).
HARNESS_SCRIPT = r'''
"""rengine-fork frida stream harness — runs inside the redroid
container. Takes <pkg> <script.js> <out.json> <budget_sec> [<mode>]
where mode is `batch` (default) or `live`.

Attaches to the guest frida-server via `frida.get_usb_device()` (the
server lane 5b provisioned), spawns the package, loads the script,
collects every send() message for budget_sec seconds, then writes
JSON to out.json.

In LIVE mode, additionally emits one JSON object per line to stdout
AND appends it to <out_path>.live.jsonl so the host worker can
`tail -F` it in real time.

Exit 0 on happy path, 2 on protocol error, 3 on timeout-with-no-
messages, 4 on frida import error."""
import json, os, sys, time
try:
    import frida
except Exception as exc:  # noqa: BLE001
    sys.stderr.write(f"HARNESS_IMPORT_ERROR: {exc}\n")
    sys.exit(4)

argv = sys.argv[1:]
pkg, script_path, out_path = argv[0], argv[1], argv[2]
budget = float(argv[3])
mode = argv[4] if len(argv) > 4 else "batch"

live_path = out_path + ".live.jsonl"
live_f = open(live_path, "a", encoding="utf-8", buffering=1) if mode == "live" else None

try:
    device = frida.get_usb_device(timeout=10)
except Exception as exc:  # noqa: BLE001
    sys.stderr.write(f"HARNESS_DEVICE_ERROR: {exc}\n")
    if live_f:
        live_f.close()
    sys.exit(2)

messages = []
errors = []

def _emit_live(msg):
    if live_f is None:
        return
    try:
        line = json.dumps(msg)
    except (TypeError, ValueError):
        return
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass
    try:
        live_f.write(line + "\n")
        live_f.flush()
    except Exception:  # noqa: BLE001
        pass

def on_message(msg, data):
    msg["_ts"] = time.time()
    if data is not None:
        msg["_bytes"] = len(data)
    messages.append(msg)
    if msg.get("type") == "error":
        errors.append(msg)
    _emit_live(msg)

try:
    pid = device.spawn([pkg])
    session = device.attach(pid)
    with open(script_path, "r", encoding="utf-8") as f:
        src = f.read()
    script = session.create_script(src)
    script.on("message", on_message)
    script.load()
    device.resume(pid)
    time.sleep(budget)
    try:
        session.detach()
    except Exception:  # noqa: BLE001
        pass
except Exception as exc:  # noqa: BLE001
    sys.stderr.write(f"HARNESS_RUN_ERROR: {exc}\n")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"messages": messages, "errors": errors, "fatal": str(exc)}, f)
    if live_f:
        live_f.close()
    sys.exit(2)

with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"messages": messages, "errors": errors}, f)
if live_f:
    live_f.close()

sys.exit(0 if messages else 3)
'''


class FridaStreamError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class FridaStreamUnavailable(FridaStreamError):
    """The worker image lacks python3 or frida-python inside the
    redroid container — the caller emits a BLOCKED finding."""


@dataclass
class FridaRunResult:
    script_name: str
    exit_code: int
    messages: list[dict]
    errors: list[dict]
    stderr_tail: str


class FridaStreamRunner:
    def __init__(
        self,
        container: RedroidContainer,
        *,
        budget_sec: float = _DEFAULT_SCRIPT_BUDGET_SEC,
        mode: StreamMode = StreamMode.BATCH,
        live_queue: asyncio.Queue | None = None,
        project_id: str | None = None,
        run_id: str | None = None,
    ) -> None:
        self._ctl = container
        self._budget = budget_sec
        self._mode = mode
        # Caller provides the queue it wants to drain. When mode=LIVE
        # and no queue is passed, we allocate one the caller can read
        # via `.live_queue` (useful for CLI "follow" flows).
        self._live_queue: asyncio.Queue | None = (
            live_queue
            if live_queue is not None
            else (asyncio.Queue() if mode == StreamMode.LIVE else None)
        )
        # When both are set, every live message is also published to
        # the stock project:<project_id> SSE channel so any browser
        # subscriber on that project sees the stream in real time.
        # Publish is fire-and-forget: a dead Redis never fails the run.
        self._project_id = project_id
        self._run_id = run_id

    @property
    def mode(self) -> StreamMode:
        return self._mode

    @property
    def live_queue(self) -> asyncio.Queue | None:
        return self._live_queue

    async def ensure_harness(self, tmpdir: Path) -> str:
        """Writes the harness to tmpdir, docker-cp's it into the
        container. Returns the in-container path."""
        tmpdir.mkdir(parents=True, exist_ok=True)
        harness = tmpdir / "frida_harness.py"
        harness.write_text(HARNESS_SCRIPT)
        in_container = "/tmp/frida_harness.py"
        await self._ctl.copy_in(harness, in_container)
        return in_container

    async def preflight(self) -> None:
        """Verify python3 + frida are importable inside the
        container. Raises FridaStreamUnavailable with a clear message
        the caller surfaces as a BLOCKED finding — don't let a
        missing dep look like a scanner-level failure."""
        rc, _, _ = await self._ctl.adb(
            ["shell", "which", "python3"], timeout=10
        )
        if rc != 0:
            # `adb shell` inside the redroid guest may not have python3;
            # the harness runs via `docker exec` not `adb shell`. Test
            # via docker exec instead.
            pass
        rc2, out, err = await self._exec_in_container(
            ["python3", "-c", "import frida; print(frida.__version__)"]
        )
        if rc2 != 0:
            raise FridaStreamUnavailable(
                "frida.worker_deps_missing",
                (
                    "python3+frida not available inside the redroid "
                    f"container: rc={rc2} stderr={err[:200]}"
                ),
            )

    async def run_script(
        self,
        *,
        script_name: str,
        script_source: str,
        package_name: str,
        host_tmpdir: Path,
        harness_in_container: str,
    ) -> FridaRunResult:
        """Run one Frida script against one package. Returns parsed
        messages + stderr tail."""
        script_id = uuid.uuid4().hex[:8]
        local_script = host_tmpdir / f"script-{script_id}.js"
        local_script.write_text(script_source)
        in_container_script = f"/tmp/frida-{script_id}.js"
        in_container_out = f"/tmp/frida-{script_id}.out.json"

        await self._ctl.copy_in(local_script, in_container_script)

        argv = [
            "python3",
            harness_in_container,
            package_name,
            in_container_script,
            in_container_out,
            str(self._budget),
            self._mode.value,
        ]

        # In live mode we run the harness and the tailer concurrently.
        # The tailer reads <out>.live.jsonl line-by-line and pushes
        # onto self._live_queue so operators see events as they land.
        tail_task: asyncio.Task | None = None
        if self._mode == StreamMode.LIVE and self._live_queue is not None:
            tail_task = asyncio.create_task(
                self._tail_jsonl(
                    in_container_out + ".live.jsonl",
                    budget=self._budget + 15,
                )
            )

        try:
            rc, _, err = await self._exec_in_container(
                argv,
                # Give the harness 10s headroom over its own budget so the
                # subprocess has time to tear down cleanly.
                timeout=self._budget + 15,
            )
        finally:
            if tail_task is not None:
                tail_task.cancel()
                try:
                    await tail_task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
                # Signal end-of-stream to consumers so a `for msg in
                # queue` loop can exit cleanly.
                if self._live_queue is not None:
                    await self._live_queue.put(None)

        # Pull the result back onto the host — even on nonzero rc,
        # because the harness writes partial progress on failure.
        parsed = await self._read_container_json(in_container_out)
        messages = parsed.get("messages", [])
        errors = parsed.get("errors", [])
        if "fatal" in parsed:
            errors = [
                *errors,
                {"type": "fatal", "description": parsed["fatal"]},
            ]
        return FridaRunResult(
            script_name=script_name,
            exit_code=rc,
            messages=messages,
            errors=errors,
            stderr_tail=err[-2000:],
        )

    async def collect_logcat(self) -> str:
        """`adb logcat -d -t N` — a snapshot from boot to now,
        capped at N lines. Best-effort; returns empty on failure."""
        rc, out, _ = await self._ctl.adb(
            ["logcat", "-d", "-t", str(_LOGCAT_TAIL_LINES)],
            timeout=30,
        )
        if rc != 0:
            return ""
        # Cap for the DB: last N lines already capped but a single
        # line could be enormous; hard-trim.
        return out[-80_000:]

    # ---- internal helpers ----

    async def _tail_jsonl(self, path: str, *, budget: float) -> None:
        """`docker exec tail -n +1 -F <path>` and push each line as a
        parsed JSON onto self._live_queue.

        tail -F keeps retrying on ENOENT, so we can start the tail
        BEFORE the harness creates the file. A malformed line is
        dropped silently — the batch final JSON is the authoritative
        record.
        """
        if self._live_queue is None:
            return
        argv = [
            "docker", "exec", self._ctl.name,
            "tail", "-n", "+1", "-F", path,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError:
            return

        async def _consume():
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                await self._live_queue.put(msg)
                # SSE fan-out to project subscribers. Fire-and-forget;
                # a Redis blip must not stall the tail loop.
                if self._project_id and self._run_id:
                    try:
                        from shared.services.event_publisher import (
                            publish_android_run_message_sync,
                        )
                        publish_android_run_message_sync(
                            self._project_id, self._run_id, msg
                        )
                    except Exception:
                        logger.debug("sse publish failed", exc_info=True)

        try:
            await asyncio.wait_for(_consume(), timeout=budget)
        except asyncio.TimeoutError:
            pass
        finally:
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass

    async def probe_live_mode(self) -> tuple[bool, str]:
        """Can this container's `docker exec tail -F` do what live
        mode needs? Cheap: just checks `which tail`. Returns
        (ok, reason) — the capability probe surfaces this."""
        rc, out, err = await self._exec_in_container(
            ["sh", "-c", "which tail"], timeout=5
        )
        if rc != 0 or not out.strip():
            return False, (
                f"`tail` not on PATH inside the container: "
                f"rc={rc} stderr={err[:200]}"
            )
        return True, f"tail at {out.strip()}"

    async def _exec_in_container(
        self, argv: list[str], *, timeout: float = 30.0
    ) -> tuple[int, str, str]:
        full = ["docker", "exec", self._ctl.name, *argv]
        try:
            proc = await asyncio.create_subprocess_exec(
                *full,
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

    async def _read_container_json(self, path: str) -> dict:
        rc, out, _ = await self._exec_in_container(
            ["cat", path], timeout=15
        )
        if rc != 0:
            return {}
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            return {}
        if not isinstance(parsed, dict):
            return {}
        return parsed


def messages_to_findings(
    *,
    script_name: str,
    messages: list[dict],
    errors: list[dict],
    logcat_tail: str,
) -> list[AndroidFinding]:
    """Turn the harness's message stream into AndroidFinding rows.

    Each frida send() with a payload shaped
    `{"title": "...", "severity": "...", "category": "...", "evidence": {...}}`
    becomes one finding. Other messages are bundled into a META
    finding so operators can still inspect them.
    """
    structured: list[AndroidFinding] = []
    unstructured: list[dict] = []

    for msg in messages:
        payload = msg.get("payload") if isinstance(msg, dict) else None
        if _is_structured_finding(payload):
            structured.append(
                AndroidFinding(
                    title=_clip(payload["title"], 200),
                    severity=_clean_severity(payload.get("severity", "low")),
                    category=_clip(
                        payload.get("category", "frida.event"), 80
                    ),
                    description=_clip(
                        payload.get("description", ""), 2000
                    ),
                    evidence={
                        "script": script_name,
                        "ts": msg.get("_ts"),
                        "payload": _clip_dict(
                            payload, _MAX_MESSAGE_CHARS
                        ),
                    },
                    observed_at=_dt_from_ts(msg.get("_ts")),
                )
            )
        else:
            unstructured.append(msg)

    # Always emit a meta finding so the run has a visible anchor even
    # if the researcher's script didn't send() anything structured.
    meta = AndroidFinding(
        title=f"[frida] {script_name} — {len(structured)} structured, "
        f"{len(unstructured)} raw, {len(errors)} errors",
        severity="info" if not errors else "low",
        category="meta.frida_run",
        description=(
            "Frida run summary. Structured send() payloads become "
            "their own findings above; unstructured messages and "
            "error frames are captured in evidence for reference."
        ),
        evidence={
            "script": script_name,
            "unstructured_messages": [
                _clip_dict(m, _MAX_MESSAGE_CHARS) for m in unstructured[:50]
            ],
            "errors": [
                _clip_dict(e, _MAX_MESSAGE_CHARS) for e in errors[:20]
            ],
            "logcat_tail": logcat_tail[-20_000:],
        },
    )
    return [*structured, meta]


# ---- small utils ----


def _is_structured_finding(payload) -> bool:
    return (
        isinstance(payload, dict)
        and isinstance(payload.get("title"), str)
        and isinstance(payload.get("category", "frida.event"), str)
    )


def _clean_severity(raw: str) -> str:
    val = str(raw).lower().strip()
    if val in ("critical", "high", "medium", "low", "info", "unknown"):
        return val
    return "unknown"


def _clip(s: str, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def _clip_dict(d: dict, n: int) -> dict:
    """Cap a dict's JSON-serialized size without losing structure."""
    try:
        blob = json.dumps(d)
    except (TypeError, ValueError):
        return {"_clip_error": True, "repr": repr(d)[:n]}
    if len(blob) <= n:
        return d
    return {
        "_clipped": True,
        "_original_size": len(blob),
        "_sample": blob[: n // 2] + "..." + blob[-n // 4 :],
    }


def _dt_from_ts(ts) -> datetime | None:
    if not isinstance(ts, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc)
    except (ValueError, OSError):
        return None
