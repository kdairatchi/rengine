"""Evidence bundle service.

[sidecar-ok: new service package for a new domain object (evidence
bundles uploaded by external browser tools). Follows the same shape as
shared/services/package_registry/ and shared/services/vuln_inventory/ —
one package per domain-object write path, no parallel registry.]
"""

from __future__ import annotations

from shared.services.evidence_bundle.service import (
    EvidenceBundleIngestError,
    EvidenceBundleService,
    IngestedEvidenceBundle,
    MetadataIn,
    STORAGE_SUBDIR,
    ScreenshotIn,
    UnauthorizedTarget,
    assert_target_access,
)

__all__ = [
    "EvidenceBundleService",
    "EvidenceBundleIngestError",
    "IngestedEvidenceBundle",
    "MetadataIn",
    "ScreenshotIn",
    "STORAGE_SUBDIR",
    "UnauthorizedTarget",
    "assert_target_access",
]
