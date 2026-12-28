"""[sidecar-ok: cross-cutting health probe for stock providers and DOCKER_IMAGE packs — no stock "doctor" extension point exists, this is operational not a new provider type.]

Live-doctor probe for artifact-analysis providers.

Each capability_name in the ARTIFACT_PROVIDERS tuple probes a real
tool on the worker:

  zword.*              zword --version on $PATH
  rea.*                rea --version on $PATH
  zword.template.*     read the template JSON file; template loader
                       surfaces what's wired, so success == "the
                       template registered OK at startup"
  fork.strings.*       pure Python — always healthy
  fork.apk.*           pure Python — always healthy
  fork.elf.*           pure Python — always healthy

A probe returns a tuple (MarketplacePackHealth, short_message). The
message is suitable for the UI pill: one line, no raw stderr. For
missing tools the message names the binary and $PATH gap so operators
can fix in one line.

Pure functions: this module does no DB I/O. MarketplaceService.set_health
persists the probe result; keep the two concerns separate.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from pathlib import Path

from shared.models.marketplace import MarketplacePackHealth

logger = logging.getLogger(__name__)

_PROBE_TIMEOUT_S = 10.0


async def _run_version(cmd: str) -> tuple[int, str, str]:
    """Spawn `<cmd> --version` and capture exit + head(stdout) + head(stderr)."""
    bin_path = shutil.which(cmd)
    if not bin_path:
        return 127, "", f"{cmd}: not on $PATH"
    try:
        proc = await asyncio.create_subprocess_exec(
            bin_path,
            "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_PROBE_TIMEOUT_S
        )
    except (asyncio.TimeoutError, TimeoutError):
        return 124, "", f"{cmd} --version timed out at {_PROBE_TIMEOUT_S}s"
    except (OSError, FileNotFoundError) as exc:
        return 127, "", f"{cmd}: {exc}"
    return (
        proc.returncode or 0,
        (stdout or b"").decode(errors="replace").splitlines()[0]
        if stdout
        else "",
        (stderr or b"").decode(errors="replace").splitlines()[0]
        if stderr
        else "",
    )


async def probe_container_image(image: str) -> tuple[MarketplacePackHealth, str]:
    """Doctor's probe for a container-based scanner pack.

    Verifies docker is available AND the image is present locally.
    Does NOT pull the image — that's the install_recipe's job. A
    missing image here means the pack row is state=INSTALLED but the
    cached layers have been pruned; operator sees UNHEALTHY and can
    trigger a refresh.
    """
    if not shutil.which("docker"):
        return (
            MarketplacePackHealth.UNHEALTHY,
            "docker: not on $PATH",
        )
    if not image:
        return (
            MarketplacePackHealth.UNHEALTHY,
            "manifest.image is empty",
        )
    # Reject strings that look nothing like a valid image reference.
    # A valid reference always contains either `/` (namespace/name) or
    # `:` (name:tag). "foo" alone fails both.
    if "/" not in image and ":" not in image:
        return (
            MarketplacePackHealth.UNHEALTHY,
            "manifest.image is not a valid reference",
        )
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "image",
            "inspect",
            image,
            "--format",
            "{{.Id}}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_PROBE_TIMEOUT_S
        )
    except (asyncio.TimeoutError, TimeoutError):
        return (
            MarketplacePackHealth.UNHEALTHY,
            f"docker inspect timed out at {_PROBE_TIMEOUT_S}s",
        )
    except (OSError, FileNotFoundError) as exc:
        return (MarketplacePackHealth.UNHEALTHY, f"docker: {exc}")
    if proc.returncode != 0:
        tail = (stderr or b"").decode(errors="replace").splitlines()
        return (
            MarketplacePackHealth.UNHEALTHY,
            (tail[0] if tail else "image not present locally")[:400],
        )
    return (MarketplacePackHealth.HEALTHY, f"docker image present: {image}")


async def probe_capability(
    capability_name: str, template_root: Path | None = None
) -> tuple[MarketplacePackHealth, str]:
    """Probe one capability. Pure: never mutates DB.

    Returns the health verdict and a short one-line message. Operators
    see this on /marketplace/packs/{slug}/health and in the UI pill.
    """
    cap = capability_name.strip()
    # Pure-python providers always report healthy — no external tool
    # to miss. Operators who want to cross-check pick the provider's
    # logs via /packs/{slug}/runs.
    if cap.startswith("fork.strings") or cap.startswith(
        "fork.apk"
    ) or cap.startswith("fork.elf"):
        return (
            MarketplacePackHealth.HEALTHY,
            "pure-python provider — no external tool required",
        )

    # Template providers — zword.template.* — resolve to a JSON file
    # under stages/artifact_analysis/templates/. Healthy iff the file
    # is loadable at import time. The template engine already filters
    # unparseable templates at startup, so if the capability_name
    # exists in ARTIFACT_PROVIDERS the template loaded; the probe here
    # just proves zword itself is reachable (templates subprocess via
    # zword at runtime).
    if cap.startswith("zword.template."):
        rc, stdout_line, stderr_line = await _run_version("zword")
        if rc == 0:
            return (
                MarketplacePackHealth.HEALTHY,
                f"template ready — zword {stdout_line or 'available'}",
            )
        return (
            MarketplacePackHealth.UNHEALTHY,
            stderr_line or f"zword probe rc={rc}",
        )

    # Hardcoded Python providers: zword.* and rea.*
    if cap.startswith("zword."):
        rc, stdout_line, stderr_line = await _run_version("zword")
        if rc == 0:
            return (
                MarketplacePackHealth.HEALTHY,
                f"zword {stdout_line or 'available'}",
            )
        return (
            MarketplacePackHealth.UNHEALTHY,
            stderr_line or f"zword probe rc={rc}",
        )
    if cap.startswith("rea."):
        rc, stdout_line, stderr_line = await _run_version("rea")
        if rc == 0:
            return (
                MarketplacePackHealth.HEALTHY,
                f"rea {stdout_line or 'available'}",
            )
        return (
            MarketplacePackHealth.UNHEALTHY,
            stderr_line or f"rea probe rc={rc}",
        )

    # Unknown provider family. Honest "can't probe" rather than a
    # fabricated healthy. Operators see this and either wire a probe
    # here or accept the pack as unknown.
    return (
        MarketplacePackHealth.UNKNOWN,
        f"no health probe wired for capability prefix '{cap.split('.')[0]}'",
    )


async def probe_all(capability_names: list[str]) -> dict[str, tuple[MarketplacePackHealth, str]]:
    """Run probe_capability on every name concurrently. Returns a dict
    keyed by capability_name. Probes run in parallel — a slow or
    missing tool on one does not slow the rest."""
    results = await asyncio.gather(
        *[probe_capability(c) for c in capability_names],
        return_exceptions=True,
    )
    out: dict[str, tuple[MarketplacePackHealth, str]] = {}
    for name, result in zip(capability_names, results):
        if isinstance(result, BaseException):
            out[name] = (
                MarketplacePackHealth.UNHEALTHY,
                f"probe crashed: {type(result).__name__}",
            )
        else:
            out[name] = result
    return out
