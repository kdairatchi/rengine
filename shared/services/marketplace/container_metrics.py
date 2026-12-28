"""[sidecar-ok: docker-stats sampler + kill helper, attaches to the stock ContainerArtifactProvider lifecycle, no new provider shape or metrics table.]

Live metrics for in-flight container scans.

Samples `docker stats --no-stream --format json <container_name>` at
a fixed interval during a run. Returns the peak CPU%% and peak RSS
seen. Also exposes `stop(container_name)` for operator cancel.

No DB coupling — callers pass the peak values into
ArtifactProviderRun.cpu_pct_peak / .rss_bytes_peak when they record
the run. That keeps this module testable without a session.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_SAMPLE_INTERVAL_S = 1.0
_STATS_TIMEOUT_S = 3.0


@dataclass(slots=True)
class LivePeaks:
    cpu_pct_peak: float = 0.0
    rss_bytes_peak: int = 0
    samples_taken: int = 0


def _parse_mem_usage(value: str) -> int:
    """docker stats returns `123MiB / 512MiB`. Extract the LHS in bytes."""
    if not value:
        return 0
    lhs = value.split("/")[0].strip().lower()
    for suffix, mult in (
        ("gib", 1024**3),
        ("mib", 1024**2),
        ("kib", 1024),
        ("gb", 10**9),
        ("mb", 10**6),
        ("kb", 10**3),
        ("b", 1),
    ):
        if lhs.endswith(suffix):
            num = lhs[: -len(suffix)].strip()
            try:
                return int(float(num) * mult)
            except ValueError:
                return 0
    try:
        return int(float(lhs))
    except ValueError:
        return 0


def _parse_cpu(value: str) -> float:
    if not value:
        return 0.0
    v = value.strip().rstrip("%")
    try:
        return float(v)
    except ValueError:
        return 0.0


async def _one_sample(container_name: str) -> tuple[float, int] | None:
    """Single `docker stats` call. Returns None if container is gone
    or docker errored."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None
    try:
        proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "stats",
            "--no-stream",
            "--format",
            "{{json .}}",
            container_name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(
            proc.communicate(), timeout=_STATS_TIMEOUT_S
        )
    except (asyncio.TimeoutError, TimeoutError):
        return None
    except (OSError, FileNotFoundError):
        return None
    if proc.returncode != 0:
        return None
    try:
        line = stdout.decode(errors="replace").strip().splitlines()[0]
        data = json.loads(line)
    except (IndexError, json.JSONDecodeError):
        return None
    cpu = _parse_cpu(data.get("CPUPerc") or "")
    rss = _parse_mem_usage(data.get("MemUsage") or "")
    return cpu, rss


async def sample_until_done(
    container_name: str, stop_event: asyncio.Event
) -> LivePeaks:
    """Poll `docker stats` on `container_name` until `stop_event` is
    set (the main run finished). Updates peaks in-place."""
    peaks = LivePeaks()
    while not stop_event.is_set():
        got = await _one_sample(container_name)
        if got is None:
            # Container already gone or docker unavailable — nothing
            # more to sample.
            break
        cpu, rss = got
        peaks.samples_taken += 1
        if cpu > peaks.cpu_pct_peak:
            peaks.cpu_pct_peak = cpu
        if rss > peaks.rss_bytes_peak:
            peaks.rss_bytes_peak = rss
        try:
            await asyncio.wait_for(
                stop_event.wait(), timeout=_SAMPLE_INTERVAL_S
            )
        except (asyncio.TimeoutError, TimeoutError):
            continue
    return peaks


async def list_running_for_capability(capability_name: str) -> list[str]:
    """Return container names for in-flight scans of this capability.

    Scans the Docker daemon via `docker ps --filter name=<prefix>`
    where the prefix is the one make_container_name encodes
    (rengine-scan--<cap-with-dashes>--). Safe to call when no
    containers match — returns an empty list.
    """
    docker_bin = shutil.which("docker")
    if not docker_bin or not capability_name:
        return []
    safe_cap = capability_name.replace(".", "-")[:60]
    prefix = f"rengine-scan--{safe_cap}--"
    try:
        proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "ps",
            "--filter",
            f"name={prefix}",
            "--format",
            "{{.Names}}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(
            proc.communicate(), timeout=5.0
        )
    except (asyncio.TimeoutError, TimeoutError):
        return []
    except (OSError, FileNotFoundError):
        return []
    if proc.returncode != 0:
        return []
    names = [
        line.strip()
        for line in (stdout or b"").decode(errors="replace").splitlines()
        if line.strip().startswith(prefix)
    ]
    return names


async def stop(container_name: str) -> bool:
    """Operator cancel — `docker kill <name>`. Returns True on
    successful kill, False otherwise (container already gone, etc).
    Safe to call on a name that doesn't exist."""
    docker_bin = shutil.which("docker")
    if not docker_bin or not container_name:
        return False
    try:
        proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "kill",
            container_name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        rc = await asyncio.wait_for(proc.wait(), timeout=5.0)
    except (asyncio.TimeoutError, TimeoutError):
        return False
    except (OSError, FileNotFoundError):
        return False
    return rc == 0
