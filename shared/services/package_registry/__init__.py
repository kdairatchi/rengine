"""Package-registry preview/commit pipeline.

Pure domain today (PURL parse, resolve, allowlist, metadata extract);
scratch store + FastAPI orchestration land in 47-02b.
"""

from __future__ import annotations

from shared.services.package_registry.allowlist import (
    DEFAULT_ALLOWLIST,
    allowlist_from_env,
    is_allowed,
)
from shared.services.package_registry.metadata import (
    PackageMetadata,
    extract_docker_metadata,
    extract_npm_metadata,
    extract_pypi_sdist_metadata,
    extract_pypi_wheel_metadata,
)
from shared.services.package_registry.purl import (
    InvalidPurl,
    PackageCoord,
    parse_purl,
)
from shared.services.package_registry.preview import (
    PREVIEW_SCRATCH_ROOT,
    AllowlistViolation,
    KindMismatch,
    PreviewService,
    PypiIndexError,
    RegistryPreview,
    SkopeoRequired,
)
from shared.services.package_registry.resolve import (
    DownloadPlan,
    PlanKind,
    UnsupportedCoordType,
    resolve_coord,
)
from shared.services.package_registry.scratch import ScratchStore, ScratchToken

__all__ = [
    "AllowlistViolation",
    "DEFAULT_ALLOWLIST",
    "DownloadPlan",
    "InvalidPurl",
    "KindMismatch",
    "PackageCoord",
    "PREVIEW_SCRATCH_ROOT",
    "PackageMetadata",
    "PlanKind",
    "PreviewService",
    "PypiIndexError",
    "RegistryPreview",
    "ScratchStore",
    "ScratchToken",
    "SkopeoRequired",
    "UnsupportedCoordType",
    "allowlist_from_env",
    "extract_docker_metadata",
    "extract_npm_metadata",
    "extract_pypi_sdist_metadata",
    "extract_pypi_wheel_metadata",
    "is_allowed",
    "parse_purl",
    "resolve_coord",
]
