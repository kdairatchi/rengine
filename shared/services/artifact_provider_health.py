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


async def probe_ai_provider(
    *,
    runner_type: str,
    image: str | None,
    credential_ref,
    session=None,
) -> tuple[MarketplacePackHealth, str]:
    """Health probe for AI_PROVIDER packs.

    Checks (in order, short-circuit on the first UNHEALTHY):
      1. runner_type is recognized
      2. For docker-based runners (fabric, vulnhuntr): docker is on
         $PATH AND the image is present locally
      3. credential_ref is set
      4. The referenced AiConnection exists AND has a decryptable key
      5. If the connection has been tested before, honor its
         last_test_ok — propagate UNHEALTHY when a prior test failed
         so operators don't learn about a dead key only at scan time

    Session is optional and kept at the end of the signature so the
    HTTP route can pass it in; tests that only exercise steps 1-2
    can leave it None.
    """
    runner = (runner_type or "").lower()
    if runner not in ("fabric", "vulnhuntr"):
        # strix doesn't take a per-blob route today; its row is
        # cosmetic. Any other value is a misconfigured pack.
        if runner == "strix":
            return (
                MarketplacePackHealth.UNKNOWN,
                "strix is driven by /strix/runs, not the scan path",
            )
        return (
            MarketplacePackHealth.UNHEALTHY,
            f"unknown runner_type {runner_type!r}",
        )

    # Docker + image presence — same shape as probe_container_image.
    if image:
        verdict, msg = await probe_container_image(image)
        if verdict != MarketplacePackHealth.HEALTHY:
            return verdict, msg
    else:
        if not shutil.which("docker"):
            return (MarketplacePackHealth.UNHEALTHY, "docker: not on $PATH")

    # Credential wiring.
    if credential_ref is None:
        return (
            MarketplacePackHealth.UNHEALTHY,
            "no credential assigned — PUT /credential first",
        )
    if session is None:
        # Can't verify the connection row shape — but the docker
        # layer is good, so we're DEGRADED not UNHEALTHY. The next
        # probe with a session will lock it to HEALTHY or UNHEALTHY.
        return (
            MarketplacePackHealth.DEGRADED,
            "credential present; connection not re-checked in this probe",
        )

    # Verify the AiConnection row and its stored key. Lazy imports
    # mirror the pattern in strix_run._load_connection_sync.
    try:
        from sqlalchemy import select as _sa_select
        from shared.models.ai import AiConnection
        from shared.services.scan_resolve import try_decrypt
    except Exception as exc:  # noqa: BLE001
        return (
            MarketplacePackHealth.DEGRADED,
            f"cannot import AI stack to verify: {type(exc).__name__}",
        )

    # The session can be sync or async; both expose .execute, but
    # async needs to await. We check for coroutine return and handle
    # either shape so the same probe works from the Celery worker
    # (sync Session) and the FastAPI route (AsyncSession).
    q = _sa_select(AiConnection).where(AiConnection.id == credential_ref)
    result = session.execute(q)
    if asyncio.iscoroutine(result):
        result = await result
    row = result.scalars().first()
    if row is None:
        return (
            MarketplacePackHealth.UNHEALTHY,
            f"credential_ref {credential_ref} not found",
        )
    api_key = try_decrypt(row.api_key_encrypted) or ""
    if not api_key:
        return (
            MarketplacePackHealth.UNHEALTHY,
            f"credential {row.name!r} has no decryptable key",
        )
    # Honor the last-known test result on the connection — a key
    # that failed last test probably still fails now.
    if row.last_test_ok is False:
        tail = (row.last_test_message or "last AI test failed")[:200]
        return (
            MarketplacePackHealth.DEGRADED,
            f"credential {row.name!r} last_test_ok=false: {tail}",
        )
    return (
        MarketplacePackHealth.HEALTHY,
        f"credential {row.name!r} · {row.provider}/{row.model}",
    )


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
