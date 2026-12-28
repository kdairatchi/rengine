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

Anything unmatched falls through to `UNKNOWN`. Memory is bounded at every
step:
- reads at most `_SCAN_HEADER_BYTES` from the blob
- decompresses gzip through a streaming reader capped at the same ceiling
  (never `gzip.decompress()`, which would expand an adversarial stream
  unbounded)
- scans at most `_MAX_TAR_ENTRIES_SCANNED` tar members
- scans at most `_MAX_ZIP_NAMES_SCANNED` zip entries

A hostile archive therefore can't drive memory use past `_SCAN_HEADER_BYTES`.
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
# Wide enough that a benign package's manifest entry is reached while still
# bounding scan cost on a zip with millions of entries.
_MAX_ZIP_NAMES_SCANNED = 4096


def _looks_like_tar(buf: bytes) -> bool:
    return len(buf) >= 265 and buf[257:262] == b"ustar"


def _bounded_gunzip(compressed: bytes) -> bytes | None:
    """Decompress a gzip stream, capped at `_SCAN_HEADER_BYTES` bytes.

    Returns the decompressed prefix or None if the stream is not valid
    gzip. Streaming reader means an adversarial high-ratio gzip bomb
    expands no further than the cap.
    """
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as gz:
            return gz.read(_SCAN_HEADER_BYTES)
    except (OSError, EOFError, gzip.BadGzipFile):
        return None


def _scan_zip_for(zf: zipfile.ZipFile, predicate) -> bool:
    for i, name in enumerate(zf.namelist()):
        if i >= _MAX_ZIP_NAMES_SCANNED:
            return False
        if predicate(name):
            return True
    return False


def _is_wheel_entry(name: str) -> bool:
    return ".dist-info/METADATA" in name


def _is_apk_entry(name: str) -> bool:
    return name == "AndroidManifest.xml" or name.endswith("/AndroidManifest.xml")


def _detect_from_tar_entries(
    tar_bytes: bytes,
) -> tuple[ArtifactKind, str] | None:
    """Return (kind, reason) if the tar matches npm / pypi sdist / docker."""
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
                )
            if name.endswith("/PKG-INFO") and name.count("/") == 1:
                return (
                    ArtifactKind.PYPI_PACKAGE,
                    "tar entry: <root>/PKG-INFO (sdist)",
                )
            if name == "manifest.json":
                saw_manifest_json = True
            elif name == "config.json":
                saw_config_json = True
            if saw_manifest_json and saw_config_json:
                return (
                    ArtifactKind.DOCKER_IMAGE,
                    "tar entries: manifest.json + config.json (docker image)",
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
                if _scan_zip_for(zf, _is_wheel_entry):
                    return SubtypeResult(
                        kind=ArtifactKind.PYPI_PACKAGE,
                        confidence=0.95,
                        reasons=("zip entry: *.dist-info/METADATA (wheel)",),
                    )
                if _scan_zip_for(zf, _is_apk_entry):
                    return SubtypeResult(
                        kind=ArtifactKind.APK,
                        arch="apk",
                        confidence=0.95,
                        reasons=("zip entry: AndroidManifest.xml",),
                    )
            return magic_result

        # Gzip path: npm tarball or pypi sdist live inside. Bounded reader,
        # so an adversarial gzip stream can't expand past the cap.
        if header.startswith(_GZIP_MAGIC):
            decompressed = _bounded_gunzip(header)
            if decompressed is None:
                return magic_result
            hit = _detect_from_tar_entries(decompressed)
            if hit is not None:
                kind, reason = hit
                return SubtypeResult(kind=kind, confidence=0.9, reasons=(reason,))
            return magic_result

        # Plain tar (uncompressed docker image export).
        if _looks_like_tar(header):
            hit = _detect_from_tar_entries(header)
            if hit is not None:
                kind, reason = hit
                return SubtypeResult(kind=kind, confidence=0.9, reasons=(reason,))

        return magic_result
