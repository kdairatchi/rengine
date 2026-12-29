"""[sidecar-ok: Phase 2 preflight RAM check for the Strix run-provider. Refuse-by-default on non-Linux + cgroup headroom check (operator review 2026-12-29). The 27.9/31.1 GB screenshot is live evidence this matters.]

Strix preflight checks.

Two signals feed `check_free_ram(min_mb)`:

  1. **Host MemAvailable** from `/proc/meminfo` (Linux kernel's
     authoritative "RAM the kernel thinks is reclaimable right now",
     not MemFree — the latter is wrong per kernel docs).
  2. **cgroup v2 headroom** from `/sys/fs/cgroup/memory.max` minus
     `/sys/fs/cgroup/memory.current` when the worker is in a
     memory-limited container. Host MemAvailable is IRRELEVANT inside
     a container with a 4 GiB cap — we need the cgroup number.

Both signals must clear the threshold. Whichever is tighter wins.

**Refuse-by-default on non-Linux**: Phase 2.1 review tightened this.
On macOS/Windows the RAM gate used to silently log-and-pass, which
meant the gate disappeared on dev boxes. Now a non-Linux reading
RAISES unless `STRIX_PREFLIGHT_SKIP_RAM=1` is set in env (logged
loudly into the audit log so the skip is visible).

Exit code 4 — EXIT_RELIABILITY_FAILURE in campaign_analysis/base.py.
Raising at preflight is cheaper than finding out 20 minutes in.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path


logger = logging.getLogger(__name__)


# Minimum free RAM default — operator's strix_min_free_ram_mb. A
# config override lands on StrixRunConfig; this is the fallback.
DEFAULT_MIN_FREE_RAM_MB = 8192

_MEMINFO_PATH = Path("/proc/meminfo")

# cgroup v2 layout (what every modern Linux worker container sees).
# A caller testing against a different cgroup root passes it in via
# `reading=`.
_CGROUP_MAX_PATH = Path("/sys/fs/cgroup/memory.max")
_CGROUP_CURRENT_PATH = Path("/sys/fs/cgroup/memory.current")

# Env opt-out for non-Linux dev boxes. When set, the preflight logs
# the skip and lets the run proceed — the audit log records the
# escape hatch was used for that run_id.
_SKIP_ENV_VAR = "STRIX_PREFLIGHT_SKIP_RAM"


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
    """Resolved RAM signal.

    - `available_mb`: the tighter of host MemAvailable and cgroup
      headroom, in MiB. None when no Linux source was available.
    - `source`: human-readable origin. "meminfo+cgroup" when both
      were read, "meminfo" / "cgroup" when only one, "unavailable"
      on non-Linux.
    - `host_mb` / `cgroup_mb`: each component when read (nullable),
      so the audit log can show which signal was tighter.
    """

    available_mb: int | None
    source: str
    host_mb: int | None = None
    cgroup_mb: int | None = None


def _read_meminfo_host() -> int | None:
    """Host MemAvailable in MiB, or None when /proc/meminfo isn't
    present or doesn't have the line."""
    if not _MEMINFO_PATH.exists():
        return None
    try:
        text = _MEMINFO_PATH.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if not line.startswith("MemAvailable:"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            return int(parts[1]) // 1024  # kB → MiB
        except ValueError:
            return None
    return None


def _read_cgroup_headroom(
    max_path: Path = _CGROUP_MAX_PATH,
    current_path: Path = _CGROUP_CURRENT_PATH,
) -> int | None:
    """cgroup v2 `memory.max - memory.current` in MiB, or None when
    cgroup files aren't present or `memory.max` reads `"max"` (no
    container limit set)."""
    if not max_path.exists() or not current_path.exists():
        return None
    try:
        max_raw = max_path.read_text(encoding="utf-8").strip()
        cur_raw = current_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if max_raw == "max":
        # No cgroup cap configured — host number is the only signal.
        return None
    try:
        max_bytes = int(max_raw)
        cur_bytes = int(cur_raw)
    except ValueError:
        return None
    headroom_bytes = max(0, max_bytes - cur_bytes)
    return headroom_bytes // (1024 * 1024)


def _read_ram_signal() -> RamReading:
    """Combine host + cgroup signals; whichever is tighter wins."""
    host_mb = _read_meminfo_host()
    cgroup_mb = _read_cgroup_headroom()

    if host_mb is None and cgroup_mb is None:
        return RamReading(available_mb=None, source="unavailable")

    if host_mb is not None and cgroup_mb is not None:
        tighter = min(host_mb, cgroup_mb)
        return RamReading(
            available_mb=tighter,
            source="meminfo+cgroup",
            host_mb=host_mb,
            cgroup_mb=cgroup_mb,
        )
    if host_mb is not None:
        return RamReading(
            available_mb=host_mb, source="meminfo", host_mb=host_mb
        )
    return RamReading(
        available_mb=cgroup_mb, source="cgroup", cgroup_mb=cgroup_mb
    )


def check_free_ram(
    min_mb: int = DEFAULT_MIN_FREE_RAM_MB,
    *,
    reading: RamReading | None = None,
    env: dict[str, str] | None = None,
) -> RamReading:
    """Refuse to start when available memory is below the threshold.

    - Host `MemAvailable` AND cgroup v2 headroom are both consulted;
      the TIGHTER bound is what's compared to `min_mb`. This closes
      the "worker in a 4 GiB cgroup on a 64 GiB host" false-OK case.
    - If no Linux source is available (macOS/Windows/BSD) and the
      env opt-out STRIX_PREFLIGHT_SKIP_RAM is unset: RAISE. The
      previous "log + pass" silently removed the gate on dev boxes.
    - Opt-out via STRIX_PREFLIGHT_SKIP_RAM=1 logs the skip; the
      audit log records the escape hatch was used.

    `reading` is injectable for tests. `env` is injectable for the
    opt-out check (defaults to os.environ)."""
    r = reading if reading is not None else _read_ram_signal()
    e = env if env is not None else os.environ

    if r.available_mb is None:
        if e.get(_SKIP_ENV_VAR) == "1":
            logger.warning(
                "strix preflight: RAM check SKIPPED via %s=1 "
                "(source=%s) — audit log records the escape hatch",
                _SKIP_ENV_VAR,
                r.source,
            )
            return r
        raise StrixPreflightFailure(
            f"Strix preflight: cannot read a RAM signal (source={r.source!r}); "
            f"set {_SKIP_ENV_VAR}=1 in env to override on a non-Linux dev box, "
            "which will be recorded in the audit log",
            check="min_free_ram_mb",
            observed=None,
        )

    if r.available_mb < max(0, min_mb):
        raise StrixPreflightFailure(
            f"Strix preflight: free RAM {r.available_mb} MB < threshold "
            f"{min_mb} MB (source={r.source}, host={r.host_mb}, "
            f"cgroup={r.cgroup_mb}); refuse to start",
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
