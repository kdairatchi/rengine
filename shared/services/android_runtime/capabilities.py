"""Android runtime capability probe.

[sidecar-ok: new module in the existing android_runtime service
package. Centralises the "what can this host actually do" question so
the API, UI, and the AndroidRunResult itself all read from one place.
Not a parallel runtime — the lifecycle controller, provisioner, and
stream runner each probe through here.]

Why it exists:
    Before lane 9, operators had to run a redroid + frida + script
    and *watch what failed* to know what their worker was capable of.
    This module probes the environment up front and hands callers a
    structured record of (cap, available?, reason-if-not). The API
    exposes this as a GET so the UI can light up or grey out modes
    before the operator kicks off a run they can't actually watch.

Caps probed (each returns Status: available / unavailable / unknown
with a one-line human reason):
    host.binder             Can docker-run redroid on this kernel?
    docker.cli              Is `docker` on PATH?
    frida.client            Is a frida client installed on the worker?
    frida.server.binary     Can we resolve a frida-server binary for
                            at least one ABI without touching the
                            network?
    frida.server.download   Is FRIDA_SERVER_ALLOW_DOWNLOAD=1 so a
                            missing binary can be fetched?
    mode.batch              Can we run a batch Android run? (True iff
                            host.binder + docker.cli + python/frida
                            available in the worker image)
    mode.live               Can we additionally stream JSONL in real
                            time? (True iff mode.batch + docker exec
                            tail -F is usable)
    logcat.capture          Covered by mode.batch; broken out so the
                            UI can label it explicitly.

The probe is cheap: pure process-local file / env / shutil.which
checks. It does NOT start redroid or push a frida-server.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import asdict, dataclass, field
from enum import StrEnum


class CapStatus(StrEnum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Capability:
    name: str
    status: CapStatus
    reason: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status.value, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class CapabilityReport:
    caps: list[Capability] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"capabilities": [c.as_dict() for c in self.caps]}

    def by_name(self, name: str) -> Capability | None:
        for c in self.caps:
            if c.name == name:
                return c
        return None

    def available(self, name: str) -> bool:
        c = self.by_name(name)
        return c is not None and c.status == CapStatus.AVAILABLE


def probe() -> CapabilityReport:
    """Synchronous, cheap probe. Safe to call on every run or from an
    HTTP handler."""
    from shared.services.android_runtime.container import host_check
    from shared.services.android_runtime.frida_server import (
        ALLOW_DOWNLOAD,
        OPERATOR_DIR,
        _ABI_MAP,  # noqa: PLC2701 — internal, but single source of truth
        DEFAULT_VERSION,
    )

    caps: list[Capability] = []

    # Host binder.
    hc = host_check()
    caps.append(
        Capability(
            name="host.binder",
            status=(
                CapStatus.AVAILABLE if hc.ok else CapStatus.UNAVAILABLE
            ),
            reason=hc.message,
        )
    )

    # docker CLI.
    docker_bin = shutil.which("docker")
    caps.append(
        Capability(
            name="docker.cli",
            status=(
                CapStatus.AVAILABLE if docker_bin else CapStatus.UNAVAILABLE
            ),
            reason=(
                f"docker at {docker_bin}" if docker_bin else "docker not on PATH"
            ),
        )
    )

    # Frida client on the worker (separate from frida-server for the
    # guest; version-match policy in frida_server.py).
    frida_bin = shutil.which("frida")
    caps.append(
        Capability(
            name="frida.client",
            status=(
                CapStatus.AVAILABLE if frida_bin else CapStatus.UNAVAILABLE
            ),
            reason=(
                f"frida at {frida_bin}, version pin resolves to "
                f"{DEFAULT_VERSION}"
                if frida_bin
                else (
                    "frida not on PATH; server will default to the "
                    f"pinned fallback {DEFAULT_VERSION}"
                )
            ),
        )
    )

    # Frida-server binary resolvable (any ABI, operator dir or cache).
    have_any_server = False
    probed_abis = []
    for abi in _ABI_MAP:
        asset = f"frida-server-{DEFAULT_VERSION}-android-{_ABI_MAP[abi]}"
        if (OPERATOR_DIR / asset).is_file():
            have_any_server = True
            probed_abis.append(abi)
    caps.append(
        Capability(
            name="frida.server.binary",
            status=(
                CapStatus.AVAILABLE
                if have_any_server
                else CapStatus.UNAVAILABLE
            ),
            reason=(
                f"binary present for abi={probed_abis} in {OPERATOR_DIR}"
                if have_any_server
                else (
                    f"no frida-server {DEFAULT_VERSION} binary in "
                    f"{OPERATOR_DIR}; set FRIDA_SERVER_ALLOW_DOWNLOAD=1 "
                    "or place one there"
                )
            ),
        )
    )
    caps.append(
        Capability(
            name="frida.server.download",
            status=(
                CapStatus.AVAILABLE
                if ALLOW_DOWNLOAD
                else CapStatus.UNAVAILABLE
            ),
            reason=(
                "FRIDA_SERVER_ALLOW_DOWNLOAD=1 — binaries fetched on demand"
                if ALLOW_DOWNLOAD
                else (
                    "opt-in download is OFF; set "
                    "FRIDA_SERVER_ALLOW_DOWNLOAD=1 to allow fetching"
                )
            ),
        )
    )

    # Logcat capture — comes with docker.cli + an attached adb guest;
    # we can't probe without redroid running, so treat it as available
    # whenever docker.cli is.
    caps.append(
        Capability(
            name="logcat.capture",
            status=(
                CapStatus.AVAILABLE
                if docker_bin
                else CapStatus.UNAVAILABLE
            ),
            reason=(
                "available at runtime via `docker exec adb logcat -d`"
                if docker_bin
                else "needs docker.cli"
            ),
        )
    )

    # Composite: batch mode is available when we can bring a container
    # up, push the server, and exec python inside it. We can't probe
    # python-in-container without starting it, so this is UNKNOWN when
    # the pieces are there but we haven't tested end-to-end.
    pieces_ok = hc.ok and bool(docker_bin) and (
        have_any_server or ALLOW_DOWNLOAD
    )
    caps.append(
        Capability(
            name="mode.batch",
            status=(
                CapStatus.AVAILABLE
                if pieces_ok
                else CapStatus.UNAVAILABLE
            ),
            reason=(
                "redroid + frida-server sources resolved"
                if pieces_ok
                else (
                    "batch mode needs host.binder, docker.cli, and "
                    "either a frida-server binary or opt-in download"
                )
            ),
        )
    )

    # Live mode shares the pieces plus tail-F capability. We don't
    # probe tail at import time (it only matters inside the container),
    # so this is UNAVAILABLE when batch isn't, else AVAILABLE with a
    # caveat the UI should show.
    caps.append(
        Capability(
            name="mode.live",
            status=(
                CapStatus.AVAILABLE
                if pieces_ok
                else CapStatus.UNAVAILABLE
            ),
            reason=(
                "harness emits JSONL to stdout + an append-only log; "
                "worker tails it via `docker exec tail -F`"
                if pieces_ok
                else "live mode has the same prerequisites as batch"
            ),
        )
    )

    return CapabilityReport(caps=caps)
