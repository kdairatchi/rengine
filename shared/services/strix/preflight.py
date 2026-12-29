"""[sidecar-ok: Phase 2 preflight RAM check for the Strix run-provider. No stock preflight covers "do we have enough memory to launch a Kali sandbox"; the operator's 27.9/31.1 GB screenshot is live evidence this matters. Standalone module so the campaign-stage dispatcher can call it before provider.prepare() without pulling Docker.]

Strix preflight checks.

Only one function today: `check_free_ram(min_mb)`. Reads
`/proc/meminfo` MemAvailable (Linux-only; macOS/BSD callers fall
through to a WARN return rather than a hard refusal).

The threshold defaults to 8192 MB per the operator's
`strix_min_free_ram_mb` default. The Kali sandbox container plus a
small LLM load shouldn't need that much by itself, but a concurrent
scanner fleet already has memory pressure in our compose topology
and a Strix OOM-kill mid-run leaves ./strix_runs/<name>/ in a
half-written state (recovery is possible via `-r` but costly).

Exit code 4 — EXIT_RELIABILITY_FAILURE in campaign_analysis/base.py.
Raising at preflight is cheaper than finding out 20 minutes in.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path


logger = logging.getLogger(__name__)


# Minimum free RAM default — operator's strix_min_free_ram_mb. A
# config override lands on StrixRunConfig; this is the fallback.
DEFAULT_MIN_FREE_RAM_MB = 8192

_MEMINFO_PATH = Path("/proc/meminfo")


class StrixPreflightFailure(RuntimeError):
    """Preflight check refused to start the run.

    Exit code 4 — EXIT_RELIABILITY_FAILURE in
    stages/campaign_analysis/base.py. Separate class from
    StrixScopeViolation (exit 5) and StrixInstructionRejected (exit 2)
    so the stage dispatcher can map by exception type, no isinstance
    cascade.
    """

    exit_code = 4

    def __init__(self, message: str, *, check: str, observed: int | None = None):
        super().__init__(message)
        self.check = check
        self.observed = observed


@dataclass(frozen=True, slots=True)
class RamReading:
    """What `/proc/meminfo` reported. `available_mb` is MemAvailable
    (the right number per kernel maintainers, not MemFree). `source`
    is "/proc/meminfo" on Linux, "unavailable" elsewhere."""

    available_mb: int | None
    source: str


def _read_meminfo() -> RamReading:
    """Linux-only MemAvailable read. macOS/BSD returns None so the
    caller logs-and-passes rather than hard-failing on a dev box."""
    if not _MEMINFO_PATH.exists():
        return RamReading(available_mb=None, source="unavailable")
    try:
        text = _MEMINFO_PATH.read_text(encoding="utf-8")
    except OSError:
        return RamReading(available_mb=None, source="unavailable")
    for line in text.splitlines():
        if not line.startswith("MemAvailable:"):
            continue
        # "MemAvailable:   12345678 kB"
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            kb = int(parts[1])
        except ValueError:
            continue
        return RamReading(available_mb=kb // 1024, source="/proc/meminfo")
    return RamReading(available_mb=None, source="unavailable")


def check_free_ram(
    min_mb: int = DEFAULT_MIN_FREE_RAM_MB,
    *,
    reading: RamReading | None = None,
) -> RamReading:
    """Refuse to start when available memory is below the threshold.

    `reading` is injectable so tests can simulate a 128 MB host
    without a VM — the default path calls `_read_meminfo()`.

    - If the reading is unavailable (not Linux): log + pass. The
      downstream operator either runs on Linux or accepts the risk.
    - If available < min_mb: raise StrixPreflightFailure.
    - Otherwise: return the reading so the caller can log it.
    """
    r = reading if reading is not None else _read_meminfo()

    if r.available_mb is None:
        logger.info(
            "strix preflight: RAM check skipped (source=%s); downstream "
            "operator assumes the host has enough free memory",
            r.source,
        )
        return r

    if r.available_mb < max(0, min_mb):
        raise StrixPreflightFailure(
            f"Strix preflight: free RAM {r.available_mb} MB < threshold "
            f"{min_mb} MB; refuse to start",
            check="min_free_ram_mb",
            observed=r.available_mb,
        )

    return r


__all__ = [
    "DEFAULT_MIN_FREE_RAM_MB",
    "RamReading",
    "StrixPreflightFailure",
    "check_free_ram",
]
