"""Shared constants + the `ArtifactKind` discriminator for ARTIFACTS dimension.

Vocabulary lives in `docs/GLOSSARY.md`. Storage layout lives in
`docs/adr/0003-content-addressed-binary-storage.md`.
"""

from __future__ import annotations

import os
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping

# Ceiling on any single ingested blob (bytes). Overrideable via env.
BINARY_MAX_BYTES: int = int(os.environ.get("BINARY_MAX_BYTES", 500 * 1024 * 1024))

# How many redirects a URL ingest will follow before refusing.
URL_INGEST_MAX_REDIRECTS: int = 3


class ArtifactKind(StrEnum):
    """The discriminator on an Artifact.

    Set by `SubtypeDetector` on ingest; updatable on re-detect; never
    user-editable. See `docs/GLOSSARY.md`.
    """

    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    MACHO_UNIVERSAL = "macho_universal"
    DYLD_CACHE = "dyld_cache"
    APK = "apk"
    NPM_PACKAGE = "npm_package"
    PYPI_PACKAGE = "pypi_package"
    DOCKER_IMAGE = "docker_image"
    UNKNOWN = "unknown"


class IngestError(StrEnum):
    """Failure modes for ingest. Operator-facing strings."""

    OVERSIZE = "binary.oversize"
    TRUNCATED = "binary.truncated"
    UNSUPPORTED_CONTAINER = "binary.unsupported_container"
    FETCH_FAILED = "binary.fetch_failed"
    PATH_NOT_FOUND = "binary.path_not_found"


KIND_AGNOSTIC_PROVIDERS: tuple[str, ...] = (
    "strings",
    "yara",
    "gitleaks_on_strings",
)


SCANNERS_BY_KIND: Mapping[ArtifactKind, tuple[str, ...]] = MappingProxyType(
    {
        ArtifactKind.NPM_PACKAGE: ("npm_audit", "retire_js", "osv_dev"),
        ArtifactKind.PYPI_PACKAGE: ("pip_audit", "osv_dev"),
        ArtifactKind.DOCKER_IMAGE: ("trivy", "grype", "syft"),
    }
)
