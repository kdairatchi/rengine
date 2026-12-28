"""Metadata extractors for ingested package artifacts.

Each function takes the raw archive bytes and returns a `PackageMetadata`
record with the operator-facing fields the preview card renders. Missing
or malformed fields are tolerated (return empty strings / tuples), not
raised — a partial preview is better than a hard failure.

Memory bounds mirror `package_detect.py`: scan-header read ceiling +
fixed entry caps + bounded gzip stream (never `gzip.decompress`).
"""

from __future__ import annotations

import gzip
import io
import json
import tarfile
import zipfile
from dataclasses import dataclass, field
from typing import Mapping

_SCAN_HEADER_BYTES = 4 * 1024 * 1024
_MAX_PKG_JSON_BYTES = 1 * 1024 * 1024
_MAX_METADATA_BYTES = 1 * 1024 * 1024
_MAX_CONFIG_JSON_BYTES = 1 * 1024 * 1024
_MAX_TAR_ENTRIES = 256


@dataclass(frozen=True, slots=True)
class PackageMetadata:
    declared_version: str = ""
    license: str = ""
    dependencies: tuple[str, ...] = ()
    extras: Mapping[str, str] = field(default_factory=dict)


def _read_gzip_stream(compressed: bytes, limit: int = _SCAN_HEADER_BYTES) -> bytes | None:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as gz:
            return gz.read(limit)
    except (OSError, EOFError, gzip.BadGzipFile):
        return None


def _open_tar(tar_bytes: bytes) -> tarfile.TarFile | None:
    try:
        return tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*")
    except (tarfile.TarError, EOFError, OSError):
        return None


def _read_tar_member(tf: tarfile.TarFile, name_matcher, limit: int) -> bytes | None:
    for i, member in enumerate(tf):
        if i >= _MAX_TAR_ENTRIES:
            return None
        if member.isfile() and name_matcher(member.name):
            f = tf.extractfile(member)
            if f is None:
                return None
            return f.read(limit)
    return None


def _parse_rfc822(text: str) -> dict[str, list[str]]:
    """Parse METADATA / PKG-INFO. Multi-value keys (Requires-Dist, etc.)
    collect into a list."""
    result: dict[str, list[str]] = {}
    for line in text.splitlines():
        if not line or line[0] in " \t":
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        result.setdefault(key.strip(), []).append(value.strip())
    return result


# ---------------- npm ----------------

def extract_npm_metadata(tgz_bytes: bytes) -> PackageMetadata:
    decompressed = _read_gzip_stream(tgz_bytes)
    if decompressed is None:
        return PackageMetadata()
    tf = _open_tar(decompressed)
    if tf is None:
        return PackageMetadata()
    with tf:
        pkg_bytes = _read_tar_member(
            tf,
            lambda n: n.lstrip("./") == "package/package.json",
            _MAX_PKG_JSON_BYTES,
        )
    if not pkg_bytes:
        return PackageMetadata()
    try:
        pkg = json.loads(pkg_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return PackageMetadata()
    if not isinstance(pkg, dict):
        return PackageMetadata()

    license_field = pkg.get("license") or ""
    if isinstance(license_field, dict):
        license_field = str(license_field.get("type") or "")

    deps = pkg.get("dependencies") or {}
    dep_names = tuple(sorted(deps.keys())) if isinstance(deps, dict) else ()

    return PackageMetadata(
        declared_version=str(pkg.get("version") or ""),
        license=str(license_field),
        dependencies=dep_names,
    )


# ---------------- pypi wheel ----------------

def extract_pypi_wheel_metadata(wheel_bytes: bytes) -> PackageMetadata:
    try:
        zf = zipfile.ZipFile(io.BytesIO(wheel_bytes))
    except zipfile.BadZipFile:
        return PackageMetadata()
    with zf:
        meta_entry = None
        for name in zf.namelist():
            if name.endswith(".dist-info/METADATA"):
                meta_entry = name
                break
        if not meta_entry:
            return PackageMetadata()
        try:
            with zf.open(meta_entry) as fh:
                raw = fh.read(_MAX_METADATA_BYTES)
        except (KeyError, OSError):
            return PackageMetadata()
    return _metadata_from_rfc822(raw)


# ---------------- pypi sdist ----------------

def extract_pypi_sdist_metadata(sdist_bytes: bytes) -> PackageMetadata:
    decompressed = _read_gzip_stream(sdist_bytes)
    if decompressed is None:
        return PackageMetadata()
    tf = _open_tar(decompressed)
    if tf is None:
        return PackageMetadata()
    with tf:
        pkg_info = _read_tar_member(
            tf,
            lambda n: n.endswith("/PKG-INFO") and n.count("/") == 1,
            _MAX_METADATA_BYTES,
        )
    if not pkg_info:
        return PackageMetadata()
    return _metadata_from_rfc822(pkg_info)


def _metadata_from_rfc822(raw: bytes) -> PackageMetadata:
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return PackageMetadata()
    fields = _parse_rfc822(text)
    version = (fields.get("Version") or [""])[0]
    license_ = (fields.get("License") or [""])[0]
    # Requires-Dist lines look like "pkg (>=1.0); extra == 'x'" — we
    # keep just the package name, not the version spec.
    deps: list[str] = []
    for req in fields.get("Requires-Dist", []):
        name = req.split(";", 1)[0].split("(", 1)[0].split("[", 1)[0].strip()
        if name:
            deps.append(name)
    return PackageMetadata(
        declared_version=version,
        license=license_,
        dependencies=tuple(deps),
    )


# ---------------- docker ----------------

def extract_docker_metadata(image_bytes: bytes) -> PackageMetadata:
    tf = _open_tar(image_bytes)
    if tf is None:
        return PackageMetadata()
    with tf:
        config_bytes = _read_tar_member(
            tf,
            lambda n: n == "config.json",
            _MAX_CONFIG_JSON_BYTES,
        )
    if not config_bytes:
        return PackageMetadata()
    try:
        cfg = json.loads(config_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return PackageMetadata()
    if not isinstance(cfg, dict):
        return PackageMetadata()
    extras: dict[str, str] = {}
    for key in ("architecture", "os", "variant"):
        value = cfg.get(key)
        if isinstance(value, str) and value:
            extras[key] = value
    return PackageMetadata(extras=extras)
