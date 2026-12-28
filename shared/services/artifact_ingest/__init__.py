"""Artifact ingest pipeline — three seams any artifact-kind ticket plugs into.

Vocabulary + ADR: `docs/GLOSSARY.md` + `docs/adr/0003-content-addressed-binary-storage.md`.
"""

from __future__ import annotations

from shared.services.artifact_ingest.base import (
    ArtifactProvider,
    IngestedBlob,
    IngestFailure,
    Ingestor,
    SubtypeDetector,
    SubtypeResult,
)
from shared.services.artifact_ingest.detect import MagicByteDetector
from shared.services.artifact_ingest.ingest import (
    FileUploadIngestor,
    LocalPathIngestor,
    URLIngestor,
    blob_path,
)
from shared.services.artifact_ingest.package_detect import PackageAwareDetector

__all__ = [
    "ArtifactProvider",
    "FileUploadIngestor",
    "IngestFailure",
    "IngestedBlob",
    "Ingestor",
    "LocalPathIngestor",
    "MagicByteDetector",
    "PackageAwareDetector",
    "SubtypeDetector",
    "SubtypeResult",
    "URLIngestor",
    "blob_path",
]
