"""[sidecar-ok: DB-backed loader for installed AI_PROVIDER packs — composes FabricRunnerProvider (and future vulnhuntr/strix adapters) into the stock ArtifactProvider Protocol, no new registry.]

Load AI provider instances from marketplace_packs.

Scanner-fleet composition at scan time:

    from stages.artifact_analysis.providers import ARTIFACT_PROVIDERS
    from shared.services.artifact_ingest.container_loader import (
        load_container_providers,
    )
    from shared.services.artifact_ingest.ai_loader import load_ai_providers

    all_providers = (
        tuple(ARTIFACT_PROVIDERS)
        + tuple(await load_container_providers(session))
        + tuple(await load_ai_providers(session))
    )

Pack metadata layout for AI providers (metadata_json dict):

    {"runner_type": "fabric",
     "fabric_pattern": "summarize",
     "fabric_image": "kayvan/fabric:latest",
     "fabric_timeout_s": 180}

Future runner types (vulnhuntr, strix) dispatch here through the
same metadata.runner_type discriminator — one loader, one import
for all AI providers.
"""

from __future__ import annotations

import logging

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackKind,
    MarketplacePackState,
    MarketplaceProviderType,
)


logger = logging.getLogger(__name__)


async def load_ai_providers(session: AsyncSession) -> list:
    """Enumerate installed `blob`-type AI_PROVIDER packs (Vulnhuntr,
    Fabric) and construct per-artifact provider instances. Returns an
    empty list if none installed; never raises on a single malformed
    pack (logged + skipped so the rest of the fleet still runs).

    Phase 1: now filters by provider_type='blob' (NULL counts as 'blob'
    for pre-Phase-1 rows the migration backfills). `run`-type packs
    like Strix are served by `load_campaign_providers()` instead.
    """
    q = (
        select(MarketplacePack)
        .where(
            MarketplacePack.kind
            == MarketplacePackKind.AI_PROVIDER.value,
            MarketplacePack.state
            == MarketplacePackState.INSTALLED.value,
            # NULL + 'blob' both mean blob-type. 'run' is handled below.
            (
                MarketplacePack.provider_type.is_(None)
                | (
                    MarketplacePack.provider_type
                    == MarketplaceProviderType.BLOB.value
                )
            ),
        )
    )
    rows = (await session.execute(q)).scalars().all()

    providers: list = []
    for row in rows:
        try:
            provider = _construct_from_pack(row)
        except Exception as exc:
            logger.warning(
                "ai_loader: skip pack %s — %s: %s",
                row.slug,
                type(exc).__name__,
                exc,
            )
            continue
        if provider is not None:
            providers.append(provider)
    return providers


async def load_campaign_providers(session: AsyncSession) -> list:
    """Enumerate installed `run`-type AI_PROVIDER packs (Strix today,
    future peer DAST agents) and construct RunProvider instances. The
    `campaign_analysis` stage calls this to assemble its dispatch set.

    Isolated from `load_ai_providers()` so the blob path and the run
    path can evolve independently — different provider contract,
    different lifecycle, different stage. Per Decision A/B.

    Phase 1 returns [] on an installed Strix pack: the Strix runner
    class (stages/campaign_analysis/providers/strix_runner.py) lands
    in Phase 3. This function's seam is in place so Phase 3 is a
    single-file addition.
    """
    q = (
        select(MarketplacePack)
        .where(
            MarketplacePack.kind
            == MarketplacePackKind.AI_PROVIDER.value,
            MarketplacePack.state
            == MarketplacePackState.INSTALLED.value,
            MarketplacePack.provider_type
            == MarketplaceProviderType.RUN.value,
        )
    )
    rows = (await session.execute(q)).scalars().all()

    providers: list = []
    for row in rows:
        try:
            provider = _construct_campaign_from_pack(row)
        except Exception as exc:
            logger.warning(
                "ai_loader: skip run-pack %s — %s: %s",
                row.slug,
                type(exc).__name__,
                exc,
            )
            continue
        if provider is not None:
            providers.append(provider)
    return providers


def _construct_campaign_from_pack(row: MarketplacePack):
    """Discriminate run-type packs by metadata.runner_type. Returns a
    RunProvider instance or None (unknown runner type — skipped)."""
    meta = row.metadata_json or {}
    runner_type = (meta.get("runner_type") or "").lower()

    if runner_type == "strix":
        # Phase 3 lands:
        #   from stages.campaign_analysis.providers.strix_runner import (
        #       StrixRunProvider,
        #   )
        #   return StrixRunProvider(
        #       slug=row.slug,
        #       image=meta.get("strix_image", "rengine-strix:latest"),
        #       credential_ref=row.credential_ref,
        #       default_scan_mode=meta.get("strix_default_scan_mode", "deep"),
        #       default_budget_usd=float(meta.get("strix_default_budget_usd", 25.0)),
        #       ...
        #   )
        logger.info(
            "ai_loader: Strix pack %s installed but Phase 3 runner "
            "not yet implemented — skipping (manifest is valid, "
            "schema_version=%s)",
            row.slug,
            meta.get("schema_version", "?"),
        )
        return None

    logger.info(
        "ai_loader: run-pack %s has unknown runner_type=%r; skipped",
        row.slug,
        runner_type,
    )
    return None


def _construct_from_pack(row: MarketplacePack):
    """Discriminate by metadata.runner_type. Returns a provider
    instance or None (unknown runner type — skipped)."""
    meta = row.metadata_json or {}
    runner_type = (meta.get("runner_type") or "").lower()

    if runner_type == "fabric":
        from stages.artifact_analysis.providers.fabric_runner import (
            FabricRunnerProvider,
        )

        pattern = meta.get("fabric_pattern")
        if not pattern:
            raise ValueError("fabric pack missing metadata.fabric_pattern")
        return FabricRunnerProvider(
            slug=row.slug,
            pattern=pattern,
            image=meta.get("fabric_image", "kayvan/fabric:latest"),
            credential_ref=row.credential_ref,
            timeout_s=int(meta.get("fabric_timeout_s", 180)),
        )

    if runner_type == "vulnhuntr":
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        # Glob lists come in as JSON arrays of strings. None means
        # "use defaults"; an empty list means "no filter". We pass
        # tuple | None so the provider can distinguish both.
        raw_inc = meta.get("vulnhuntr_include_globs")
        raw_exc = meta.get("vulnhuntr_exclude_globs")
        include = (
            tuple(str(g) for g in raw_inc) if isinstance(raw_inc, list) else None
        )
        exclude = (
            tuple(str(g) for g in raw_exc) if isinstance(raw_exc, list) else None
        )
        return VulnhuntrRunnerProvider(
            slug=row.slug,
            image=meta.get("vulnhuntr_image", "rengine-vulnhuntr:latest"),
            credential_ref=row.credential_ref,
            analyze=meta.get("vulnhuntr_analyze") or None,
            timeout_s=int(meta.get("vulnhuntr_timeout_s", 1800)),
            max_files=int(meta.get("vulnhuntr_max_files", 300)),
            max_loc=int(meta.get("vulnhuntr_max_loc", 15000)),
            strict_entry_points=bool(
                meta.get("vulnhuntr_strict_entry_points", False)
            ),
            include_globs=include,
            exclude_globs=exclude,
            min_confidence=int(meta.get("vulnhuntr_min_confidence", 6)),
        )

    # strix is wired at /strix/runs and doesn't take a per-blob route;
    # its marketplace row is left as a cosmetic entry if an operator
    # creates one. Unknown runner types skip with a log so a half-built
    # pack doesn't knock out the whole fleet.
    logger.info(
        "ai_loader: pack %s has unknown runner_type=%r; skipped",
        row.slug,
        runner_type,
    )
    return None
