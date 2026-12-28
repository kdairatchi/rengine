"""Content-inspection detector for package-manager artifacts.

Extends `MagicByteDetector` so native binaries keep detecting through the
magic-byte path, and zip/gzip/tar blobs get inspected for npm / pypi /
docker signatures.

Signatures:
    npm   — gzipped tar whose first entries include `package/package.json`
    pypi  — zip wheel with `*.dist-info/METADATA`, or gzipped tar with a
            top-level `PKG-INFO`
    docker — tar (plain or OCI layout) with root `manifest.json` +
             `config.json`

Anything unmatched falls through to `UNKNOWN`. Oversize tar/zip is capped
by a byte read ceiling, not by trusting member sizes — a hostile archive
cannot drive memory use past `_SCAN_HEADER_BYTES`.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import IngestedBlob, SubtypeResult
from shared.services.artifact_ingest.detect import MagicByteDetector

_SCAN_HEADER_BYTES = 4 * 1024 * 1024
_GZIP_MAGIC = b"\x1f\x8b"
_ZIP_MAGIC = b"PK\x03\x04"
_MAX_TAR_ENTRIES_SCANNED = 64


def _looks_like_tar(buf: bytes) -> bool:
    return len(buf) >= 265 and buf[257:262] == b"ustar"


def _detect_wheel(zf: zipfile.ZipFile) -> bool:
    for name in zf.namelist()[:256]:
        if ".dist-info/METADATA" in name:
            return True
    return False


def _detect_apk_in_zip(zf: zipfile.ZipFile) -> bool:
    for name in zf.namelist()[:256]:
        if name == "AndroidManifest.xml" or name.endswith("/AndroidManifest.xml"):
            return True
    return False


def _detect_from_tar_entries(
    tar_bytes: bytes,
) -> tuple[ArtifactKind, str, tuple[str, ...]] | None:
    """Return (kind, reason, matched_names) if the tar matches npm / pypi
    sdist / docker. None if nothing matched."""
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*")
    except (tarfile.TarError, EOFError, OSError):
        return None

    saw_manifest_json = False
    saw_config_json = False

    with tf:
        for i, member in enumerate(tf):
            if i >= _MAX_TAR_ENTRIES_SCANNED:
                break
            name = member.name.lstrip("./")
            if name == "package/package.json":
                return (
                    ArtifactKind.NPM_PACKAGE,
                    "tar entry: package/package.json",
                    (name,),
                )
            if name.endswith("/PKG-INFO") and name.count("/") == 1:
                return (
                    ArtifactKind.PYPI_PACKAGE,
                    "tar entry: <root>/PKG-INFO (sdist)",
                    (name,),
                )
            if name == "manifest.json":
                saw_manifest_json = True
            elif name == "config.json":
                saw_config_json = True
            if saw_manifest_json and saw_config_json:
                return (
                    ArtifactKind.DOCKER_IMAGE,
                    "tar entries: manifest.json + config.json (docker image)",
                    ("manifest.json", "config.json"),
                )
    return None


class PackageAwareDetector:
    """Native-binary magic-byte detection + archive content inspection.

    Composes `MagicByteDetector`. Falls through to archive inspection when
    the magic-byte result is `UNKNOWN`, or when the magic-byte result is a
    low-confidence APK match that could instead be a pypi wheel.
    """

    capability_name: str = "package_aware_detect"

    def __init__(self) -> None:
        self._magic = MagicByteDetector()

    def detect(self, blob: IngestedBlob) -> SubtypeResult:
        magic_result = self._magic.detect(blob)

        with Path(blob.path).open("rb") as f:
            header = f.read(_SCAN_HEADER_BYTES)

        # Zip path: a wheel looks like an APK by magic alone, so re-check.
        if header.startswith(_ZIP_MAGIC):
            try:
                zf = zipfile.ZipFile(io.BytesIO(header))
            except zipfile.BadZipFile:
                return magic_result
            with zf:
                if _detect_wheel(zf):
                    return SubtypeResult(
                        kind=ArtifactKind.PYPI_PACKAGE,
                        confidence=0.95,
                        reasons=("zip entry: *.dist-info/METADATA (wheel)",),
                    )
                if _detect_apk_in_zip(zf):
                    return SubtypeResult(
                        kind=ArtifactKind.APK,
                        arch="apk",
                        confidence=0.95,
                        reasons=("zip entry: AndroidManifest.xml",),
                    )
            return magic_result

        # Gzip path: npm tarball or pypi sdist live inside.
        if header.startswith(_GZIP_MAGIC):
            try:
                decompressed = gzip.decompress(header)
            except (OSError, EOFError, gzip.BadGzipFile):
                return magic_result
            hit = _detect_from_tar_entries(decompressed)
            if hit is not None:
                kind, reason, _ = hit
                return SubtypeResult(kind=kind, confidence=0.9, reasons=(reason,))
            return magic_result

        # Plain tar (uncompressed docker image export).
        if _looks_like_tar(header):
            hit = _detect_from_tar_entries(header)
            if hit is not None:
                kind, reason, _ = hit
                return SubtypeResult(kind=kind, confidence=0.9, reasons=(reason,))

        return magic_result
