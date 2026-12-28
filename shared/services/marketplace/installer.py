"""Ticket 44b — execute a pack's install_recipe safely.

The recipe is loaded from the DB (operator cannot inject arbitrary
shell per-call; only the catalog author can). Still enforced:

- Hard timeout from `install_timeout_sec`.
- Scoped env: PATH, PACK_SLUG, CACHE_DIR, MEDIA_ROOT, HOME. Nothing
  from the parent process.
- cwd = scratch dir created for this run.
- stdout + stderr captured, last 8KB tail persisted.
- Returns (exit_code, log_tail, error_tail) — no exceptions escape
  except a programmer bug (asyncio crash).
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path


_LOG_TAIL_BYTES = 8192


@dataclass(frozen=True, slots=True)
class InstallResult:
    exit_code: int
    log: str          # combined stdout+stderr tail
    error: str | None # non-empty when exit_code != 0


async def run_install_recipe(
    *,
    recipe: str,
    slug: str,
    timeout_sec: int,
    media_root: Path,
    cache_root: Path | None = None,
) -> InstallResult:
    """Run the recipe string as `bash -c <recipe>`.

    Cwd is a scratch dir cleaned up on exit. Env is scoped — no
    inheritance except PATH. Timeout is hard; TERM then KILL.
    """
    if not recipe or not recipe.strip():
        return InstallResult(
            exit_code=0,
            log="(no recipe — pack has nothing to install)",
            error=None,
        )

    cache = cache_root or (media_root / "marketplace_cache")
    cache.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix=f"pack-{slug}-", dir=str(cache)))

    env = {
        "PATH": os.environ.get(
            "PATH", "/usr/local/bin:/usr/bin:/bin:/sbin"
        ),
        "HOME": str(workdir),
        "PACK_SLUG": slug,
        "CACHE_DIR": str(cache),
        "MEDIA_ROOT": str(media_root),
    }

    try:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            recipe,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(workdir),
            env=env,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=max(5, timeout_sec)
            )
        except asyncio.TimeoutError:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            return InstallResult(
                exit_code=124,
                log=f"TIMED OUT after {timeout_sec}s",
                error=f"recipe exceeded {timeout_sec}s hard limit",
            )

        out = stdout.decode(errors="replace")
        err = stderr.decode(errors="replace")
        combined = (out + "\n--- stderr ---\n" + err).strip()
        tail = combined[-_LOG_TAIL_BYTES:] if combined else ""
        exit_code = proc.returncode if proc.returncode is not None else -1
        return InstallResult(
            exit_code=exit_code,
            log=tail,
            error=err[-_LOG_TAIL_BYTES:] if exit_code != 0 else None,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
