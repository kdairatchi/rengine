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
from shared.services.package_registry.resolve import (
    DownloadPlan,
    PlanKind,
    UnsupportedCoordType,
    resolve_coord,
)

__all__ = [
    "DEFAULT_ALLOWLIST",
    "DownloadPlan",
    "InvalidPurl",
    "PackageCoord",
    "PackageMetadata",
    "PlanKind",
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
