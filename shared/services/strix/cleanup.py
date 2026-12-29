"""[sidecar-ok: Phase 3b-α pure cleanup helper for the Strix run provider. Operator Phase 3a.1 flag 2 asked for a single idempotent `cleanup_run_artifacts()` function the runner wraps every Strix invocation in. No stock cleanup pattern covers this exact triple (instruction, mcp config, target list) — rengine's own temp-file hygiene is per-stage. Living in shared/services/strix/ alongside the renderers that create the files.]

Idempotent cleanup for the Strix runner's finally block.

The Phase 3b-β runner follows this pattern:

    instr = prepare_instruction_file(...)
    mcp   = prepare_mcp_config(...)
    result = build_argv(..., instruction_file_path=instr,
                             mcp_config_path=mcp,
                             target_list_fallback_dir=run_scratch)
    try:
        popen(result.argv, env=prepare_env(...)).wait()
    finally:
        cleanup_run_artifacts(instr, mcp, result.target_list_path)

The `finally` guarantees the three temp paths are unlinked whether
the run succeeded, raised, timed out, or was cancelled. Each path
is unlinked with `missing_ok=True` so:

- Calling twice is a no-op (idempotent — operator Phase 3a.1 ask).
- A path that was never created (None / empty) is harmless.
- A path already deleted by something else (test teardown, partial
  cleanup from a previous attempt) is harmless.

Errors during unlink are logged BUT NOT RAISED — the finally
block must not mask the original exception from the try. A stuck
file is better than a lost stack trace.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)


def cleanup_run_artifacts(
    instruction_file_path: str | os.PathLike[str] | None,
    mcp_config_path: str | os.PathLike[str] | None,
    target_list_path: str | os.PathLike[str] | None,
) -> None:
    """Unlink the three Strix run temp files. Idempotent, non-raising.

    Each argument may be:
      - A path (str or os.PathLike) pointing at an existing file
        (normal case — the file is unlinked).
      - A path pointing at a non-existent file (already cleaned up
        on a prior call or never created — no-op).
      - None (the caller never created this file — no-op).

    Logs errors at WARNING but never raises. Phase 3b-β's runner
    calls this inside its `finally`, so a cleanup failure must not
    mask the original run exception.
    """
    _unlink_if_set(instruction_file_path, label="instruction_file")
    _unlink_if_set(mcp_config_path, label="mcp_config")
    _unlink_if_set(target_list_path, label="target_list")


def _unlink_if_set(
    path: str | os.PathLike[str] | None,
    *,
    label: str,
) -> None:
    """One-shot unlink helper. Catches OSError + logs."""
    if path is None:
        return
    try:
        Path(path).unlink(missing_ok=True)
    except OSError as exc:
        # Permission denied, directory-not-a-file, etc. Log and
        # move on — never raise from cleanup.
        logger.warning(
            "strix cleanup: failed to unlink %s %s: %s",
            label,
            path,
            exc,
        )


__all__ = ["cleanup_run_artifacts"]
