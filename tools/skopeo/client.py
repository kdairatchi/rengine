"""Thin subprocess adapter around `skopeo copy`.

[sidecar-ok: per-tool adapter matching the stock tools/<name>/client.py
pattern (see tools/nuclei/client.py); PreviewService invokes `copy_to_oci`
for SKOPEO-kind DownloadPlans in shared/services/package_registry/
preview.py.]

Scope: the single operation the registry preview needs — pull a
`docker://<ref>` into an OCI tarball on disk, read the bytes, return.
Does not shell any user string: `ref` is validated to match
`docker://<path>@<digest|tag>` and the subprocess call uses list args
with shell=False.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from shared.logging import get_logger

logger = get_logger(__name__)

BINARY = "skopeo"
DEFAULT_TIMEOUT = 300.0
# docker://[registry/]namespace/name[:tag|@digest] — printable ASCII only,
# no shell metacharacters, no spaces, no path traversal.
_REF_RE = re.compile(r"^docker://[A-Za-z0-9._/:@+\-]{1,512}$")


class SkopeoError(RuntimeError):
    """Operator-facing: skopeo reported an error or couldn't be invoked."""


class SkopeoNotInstalled(SkopeoError):
    """The skopeo binary is not on PATH."""


class SkopeoRefInvalid(SkopeoError):
    """The docker ref didn't match the expected shape."""


def _assert_installed() -> str:
    binary = shutil.which(BINARY)
    if binary is None:
        raise SkopeoNotInstalled(f"{BINARY!r} not found on PATH")
    return binary


def _assert_ref(ref: str) -> None:
    if not _REF_RE.match(ref):
        raise SkopeoRefInvalid(f"ref {ref!r} failed shape check")


def copy_to_oci(
    ref: str,
    *,
    max_bytes: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> bytes:
    """Pull ref into an OCI tarball and return the bytes.

    On any failure — missing binary, ref shape, subprocess error, size cap
    — raises SkopeoError. The tarball is written to a scratch file that
    is deleted before this returns, so the caller only sees the bytes.
    """
    binary = _assert_installed()
    _assert_ref(ref)

    with tempfile.TemporaryDirectory(prefix="skopeo-") as scratch:
        out_path = Path(scratch) / "image.tar"
        destination = f"oci-archive:{out_path}"
        cmd = [binary, "copy", "--src-tls-verify=true", ref, destination]
        try:
            proc = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise SkopeoError(f"{BINARY} copy timed out after {timeout}s") from exc
        except OSError as exc:
            raise SkopeoError(f"{BINARY} copy failed to launch: {exc}") from exc

        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise SkopeoError(
                f"{BINARY} copy exited {proc.returncode}: {stderr[:500]}"
            )

        if not out_path.exists():
            raise SkopeoError(
                f"{BINARY} reported success but no tarball at {out_path}"
            )

        size = out_path.stat().st_size
        if size > max_bytes:
            raise SkopeoError(
                f"OCI tarball is {size} bytes, over max {max_bytes}"
            )

        return out_path.read_bytes()
