"""[sidecar-ok: DB-backed loader for the stock ArtifactProvider Protocol — composes DOCKER_IMAGE rows into ARTIFACT_PROVIDERS at scan time, no new registry.]

Load ContainerArtifactProvider instances from marketplace_packs.

Pure read of INSTALLED, non-DISABLED MarketplacePack rows of
kind=DOCKER_IMAGE whose metadata_json parses as a ContainerManifest.
Call at scan time to compose the full provider fleet:

    from stages.artifact_analysis.providers import ARTIFACT_PROVIDERS
    from shared.services.artifact_ingest.container_loader import (
        load_container_providers,
    )

    all_providers = tuple(ARTIFACT_PROVIDERS) + tuple(
        await load_container_providers(session)
    )
    result = analyze_blob(blob, kind, all_providers, scan_ctx=ctx)

No module-level mutation — the loader is called where providers are
needed, not at import time. That keeps worker startup fast and lets
operators install a new container pack mid-session (effective on the
next scan).

Honest rules:
- Malformed manifests are SKIPPED with a log warning; they don't
  block the fleet.
- The pack's `state` must be INSTALLED. DISABLED / FAILED / AVAILABLE
  rows are not constructed into providers — the lifecycle state
  machine owns that gate.
"""

from __future__ import annotations

import logging
from typing import Iterable

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackKind,
    MarketplacePackState,
)
from stages.artifact_analysis.providers.container import (
    ContainerArtifactProvider,
    ContainerManifest,
    ContainerManifestError,
)

logger = logging.getLogger(__name__)


async def load_container_providers(
    session: AsyncSession,
) -> list[ContainerArtifactProvider]:
    """Enumerate installed DOCKER_IMAGE packs and construct providers."""
    q = (
        select(MarketplacePack)
        .where(
            MarketplacePack.kind == MarketplacePackKind.DOCKER_IMAGE.value
        )
        .where(MarketplacePack.state == MarketplacePackState.INSTALLED.value)
    )
    rows = (await session.execute(q)).scalars().all()
    return list(_build_providers(rows))


def _build_providers(
    rows: Iterable[MarketplacePack],
) -> Iterable[ContainerArtifactProvider]:
    for row in rows:
        manifest_raw = row.metadata_json or {}
        try:
            manifest = ContainerManifest.parse(manifest_raw)
        except ContainerManifestError as exc:
            # A bad manifest surfaces in two places:
            # 1. Here, as a log warning (and the pack is skipped).
            # 2. On the pack row — operators see `health_status=unhealthy`
            #    after the next doctor probe (manifest-shape failures
            #    are a health concern, not a lifecycle concern).
            logger.warning(
                "marketplace container pack '%s' has a bad manifest: %s",
                row.slug,
                exc,
            )
            continue
        # The marketplace row's slug SHOULD match the manifest's
        # capability_name — enforce it so the UI/API link up.
        # Mismatches are a developer error on the catalog side and
        # the pack is skipped with a clear message.
        if manifest.capability_name != row.slug:
            logger.warning(
                "marketplace container pack '%s': manifest.capability_name "
                "'%s' does not match the pack slug — skipping",
                row.slug,
                manifest.capability_name,
            )
            continue
        yield ContainerArtifactProvider(manifest)
