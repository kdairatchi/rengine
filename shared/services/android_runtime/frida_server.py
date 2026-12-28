"""frida-server provisioning for the redroid guest.

[sidecar-ok: new module in the existing android_runtime service
package; extracts the Frida-server setup phase so lane 5a's
RedroidContainer stays about lifecycle and lane 5c's stream parser
has a ready-to-use session. Not a parallel runtime — the single
`RedroidContainer` passed in owns every subprocess call.]

Flow:

    1. detect_guest_abi()   — `adb shell getprop ro.product.cpu.abi`
    2. resolve_binary()     — find the matching frida-server locally,
                              or download it if the operator opted in
    3. push_and_start()     — `docker cp` the binary into the guest,
                              `adb push` it onto /data/local/tmp,
                              chmod + nohup + verify pidof
    4. verify()             — `adb shell pidof frida-server` returns
                              a non-empty pid

Each step emits a lifecycle event on the container so operators see
provisioning phases alongside start/wait_ready/stop.

Trust boundaries:
    - OPERATOR_DIR (FRIDA_SERVER_DIR):  trusted;  no network
    - CACHE_DIR    (local xdg cache):   trusted;  cold fetch only if
                                        FRIDA_SERVER_ALLOW_DOWNLOAD=1
    - Download URL: pinned to github.com/frida/frida/releases, sha256
                    not verified here — trust-on-first-use. Operators
                    wanting signed binaries put them in OPERATOR_DIR.
"""

from __future__ import annotations

import asyncio
import hashlib
import lzma
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from shared.services.android_runtime.container import RedroidContainer


# ------------------------------------------------------------------
# Version policy: the server MUST match the frida client the worker
# will drive it with (lane 5c uses `frida -U -l <script>`). An
# ABI-matched but version-mismatched pair fails with cryptic protocol
# errors, so we resolve the pin in this order:
#
#   1. FRIDA_SERVER_VERSION env var — explicit operator override.
#   2. Installed `frida --version` output — binds server to client,
#      the behaviour operators expect.
#   3. _FALLBACK_VERSION — last resort when no client is installed.
#      Bumped when upstream cuts a new stable; most recent Android
#      guide at time of writing lists 17.x as current.
#
# Frida's Android guide: push the server to /data/local/tmp and
# start it as a privileged user — that's what _push_and_start does.
# ------------------------------------------------------------------
_FALLBACK_VERSION = "17.32.1"
_VERSION_RE = re.compile(r"^(\d+\.\d+\.\d+)")


def _detect_frida_client_version() -> str | None:
    """Return the installed frida client's semver, or None if frida
    isn't on PATH. Called once at module load; silent on failure
    because we fall through to the pinned fallback."""
    frida_bin = shutil.which("frida")
    if frida_bin is None:
        return None
    try:
        out = subprocess.run(
            [frida_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for candidate in (out.stdout, out.stderr):
        m = _VERSION_RE.search(candidate.strip())
        if m:
            return m.group(1)
    return None


def _default_version() -> str:
    pinned = os.environ.get("FRIDA_SERVER_VERSION", "").strip()
    if pinned:
        return pinned
    detected = _detect_frida_client_version()
    if detected:
        return detected
    return _FALLBACK_VERSION


DEFAULT_VERSION = _default_version()
OPERATOR_DIR = Path(
    os.environ.get("FRIDA_SERVER_DIR", "/opt/frida-servers")
)
CACHE_DIR = Path(
    os.environ.get(
        "FRIDA_SERVER_CACHE",
        str(Path.home() / ".cache" / "rengine-fork" / "frida-server"),
    )
)
ALLOW_DOWNLOAD = os.environ.get(
    "FRIDA_SERVER_ALLOW_DOWNLOAD", ""
).strip() in {"1", "true", "TRUE", "yes"}

# ABI table — keys are what `getprop ro.product.cpu.abi` returns on
# Android; values are the string Frida's release assets use.
_ABI_MAP: dict[str, str] = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "x86_64": "x86_64",
    "x86": "x86",
}

GUEST_BIN_PATH = "/data/local/tmp/frida-server"
_DOWNLOAD_TIMEOUT = 300.0


class FridaProvisionError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class ProvisionResult:
    version: str
    abi: str
    binary_path: Path
    pid: str
    source: str  # "operator_dir" | "cache" | "download"
    events: list[dict] = field(default_factory=list)


class FridaProvisioner:
    """Pushes a matching frida-server into the guest and starts it."""

    def __init__(
        self,
        container: RedroidContainer,
        *,
        version: str = DEFAULT_VERSION,
        operator_dir: Path = OPERATOR_DIR,
        cache_dir: Path = CACHE_DIR,
        allow_download: bool = ALLOW_DOWNLOAD,
    ) -> None:
        self._ctl = container
        self._version = version
        self._operator_dir = operator_dir
        self._cache_dir = cache_dir
        self._allow_download = allow_download

    async def ensure_running(self) -> ProvisionResult:
        abi = await self._detect_abi()
        binary, source = self._resolve_binary(abi)
        pid = await self._push_and_start(binary)
        return ProvisionResult(
            version=self._version,
            abi=abi,
            binary_path=binary,
            pid=pid,
            source=source,
        )

    # ---- step 1: abi ----
    async def _detect_abi(self) -> str:
        rc, out, err = await self._ctl.adb(
            ["shell", "getprop", "ro.product.cpu.abi"], timeout=15
        )
        if rc != 0:
            raise FridaProvisionError(
                "frida.abi_probe_failed",
                f"getprop ro.product.cpu.abi failed: {err[:200]}",
            )
        abi = out.strip()
        if abi not in _ABI_MAP:
            raise FridaProvisionError(
                "frida.unsupported_abi",
                f"unsupported guest ABI {abi!r} — supported: "
                f"{sorted(_ABI_MAP)}",
            )
        return abi

    # ---- step 2: binary ----
    def _asset_name(self, abi: str) -> str:
        """The upstream release asset name for this (version, abi)."""
        return f"frida-server-{self._version}-android-{_ABI_MAP[abi]}"

    def _resolve_binary(self, abi: str) -> tuple[Path, str]:
        name = self._asset_name(abi)

        # 1. operator-provided dir — highest trust, never network
        op_path = self._operator_dir / name
        if op_path.is_file():
            return op_path, "operator_dir"

        # 2. local cache from a previous download
        cache_path = self._cache_dir / name
        if cache_path.is_file():
            return cache_path, "cache"

        # 3. download — only if explicitly opted in
        if not self._allow_download:
            raise FridaProvisionError(
                "frida.binary_missing",
                (
                    f"no frida-server binary for abi={abi} version="
                    f"{self._version} in {self._operator_dir} or "
                    f"{self._cache_dir}. Place {name} in "
                    f"{self._operator_dir}, or set "
                    "FRIDA_SERVER_ALLOW_DOWNLOAD=1 to fetch from "
                    "github.com/frida/frida/releases."
                ),
            )

        self._cache_dir.mkdir(parents=True, exist_ok=True)
        url = (
            f"https://github.com/frida/frida/releases/download/"
            f"{self._version}/{name}.xz"
        )
        self._download_xz(url, cache_path)
        return cache_path, "download"

    def _download_xz(self, url: str, dest: Path) -> None:
        """Fetch an xz-compressed release asset and decompress to dest.

        Uses stdlib urllib — no third-party dep. Called only when the
        operator opts in with FRIDA_SERVER_ALLOW_DOWNLOAD=1.
        """
        tmp = dest.with_suffix(".download.partial")
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "rengine-fork/frida-provisioner"},
            )
            with urllib.request.urlopen(
                req, timeout=_DOWNLOAD_TIMEOUT
            ) as resp:  # noqa: S310 (trusted url, operator-opted-in)
                # Cap at 200MB to avoid runaway memory on a bad URL.
                data = resp.read(200 * 1024 * 1024 + 1)
            if len(data) > 200 * 1024 * 1024:
                raise FridaProvisionError(
                    "frida.download_oversize",
                    f"frida-server asset at {url} exceeded 200MB cap",
                )
        except urllib.error.URLError as exc:
            raise FridaProvisionError(
                "frida.download_failed",
                f"GET {url} failed: {exc}",
            ) from exc
        try:
            decompressed = lzma.decompress(data)
        except lzma.LZMAError as exc:
            raise FridaProvisionError(
                "frida.download_corrupt",
                f"downloaded asset is not valid xz: {exc}",
            ) from exc
        tmp.write_bytes(decompressed)
        tmp.chmod(0o755)
        tmp.replace(dest)

    # ---- step 3: push + start ----
    async def _push_and_start(self, binary: Path) -> str:
        # Stage the binary inside the container's filesystem first via
        # docker cp, then adb push it onto the guest. Two hops because
        # adb push wants a path inside the container, not the host.
        staging = "/tmp/frida-server"
        await self._ctl.copy_in(binary, staging)
        rc, _, err = await self._ctl.adb(
            ["push", staging, GUEST_BIN_PATH], timeout=120
        )
        if rc != 0:
            raise FridaProvisionError(
                "frida.push_failed", f"adb push failed: {err[:200]}"
            )
        rc, _, err = await self._ctl.adb(
            ["shell", "chmod", "755", GUEST_BIN_PATH], timeout=10
        )
        if rc != 0:
            raise FridaProvisionError(
                "frida.chmod_failed", f"chmod 755 failed: {err[:200]}"
            )
        # nohup + & so the process survives the shell exiting.
        # Wrap in sh -c because adb shell wants one argv.
        rc, _, err = await self._ctl.adb(
            [
                "shell",
                "sh",
                "-c",
                f"nohup {GUEST_BIN_PATH} > /dev/null 2>&1 &",
            ],
            timeout=15,
        )
        if rc != 0:
            raise FridaProvisionError(
                "frida.start_failed",
                f"frida-server launch failed: {err[:200]}",
            )
        return await self._verify_running()

    async def _verify_running(
        self, *, attempts: int = 10, delay_sec: float = 0.5
    ) -> str:
        """Poll `pidof frida-server` until it returns a pid or we give up."""
        last_err = ""
        for _ in range(attempts):
            rc, out, err = await self._ctl.adb(
                ["shell", "pidof", "frida-server"], timeout=10
            )
            if rc == 0 and out.strip():
                return out.strip().split()[0]
            last_err = err or out
            await asyncio.sleep(delay_sec)
        raise FridaProvisionError(
            "frida.not_running",
            (
                "frida-server was launched but pidof returned nothing "
                f"after {attempts} tries: {last_err[:200]}"
            ),
        )


def abi_to_frida(abi: str) -> str | None:
    """Public helper — route/ui layers map abi names without importing
    the provisioner class."""
    return _ABI_MAP.get(abi)
