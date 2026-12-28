"""[sidecar-ok: catalog sync for the TEMPLATE_SOURCE enum value — extends the stock MarketplacePack lifecycle, no parallel scheduler or row store.]

Sync a TEMPLATE_SOURCE pack's on-disk manifests into child
DOCKER_IMAGE marketplace rows. New children are dispatched for
install (docker pull) so they become usable without a second click.
Missing children are marked OUTDATED, never deleted.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlmodel import select

from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackKind,
    MarketplacePackState,
)
from stages.artifact_analysis.providers.container import (
    ContainerManifest,
    ContainerManifestError,
)
from shared.utils.datetime import utc_now

logger = logging.getLogger(__name__)

_MAX_MANIFESTS_PER_SOURCE = 500


@dataclass(frozen=True, slots=True)
class SyncReport:
    added: tuple[str, ...] = field(default_factory=tuple)
    updated: tuple[str, ...] = field(default_factory=tuple)
    unchanged: tuple[str, ...] = field(default_factory=tuple)
    outdated: tuple[str, ...] = field(default_factory=tuple)  # present before, missing now
    skipped: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (path, reason)

    @property
    def total(self) -> int:
        return (
            len(self.added) + len(self.updated) + len(self.unchanged)
        )


def _discover_manifests(cache_dir: Path) -> list[Path]:
    """Walk `cache_dir` for `*.manifest.json` files. Capped at
    _MAX_MANIFESTS_PER_SOURCE — a runaway source cannot flood the
    marketplace table."""
    if not cache_dir.exists() or not cache_dir.is_dir():
        return []
    found: list[Path] = []
    for path in cache_dir.rglob("*.manifest.json"):
        if path.is_file():
            found.append(path)
            if len(found) >= _MAX_MANIFESTS_PER_SOURCE:
                break
    return sorted(found)


def _parse_manifest_file(
    path: Path,
) -> tuple[ContainerManifest | None, str]:
    """Parse one manifest file. Returns (manifest_or_None, error_msg)."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    try:
        return ContainerManifest.parse(raw), ""
    except ContainerManifestError as exc:
        return None, str(exc)


async def sync_source(
    session: AsyncSession,
    *,
    source_pack: MarketplacePack,
    cache_dir: Path,
) -> SyncReport:
    """Sync downstream DOCKER_IMAGE rows from the manifests on disk.

    `source_pack` is the TEMPLATE_SOURCE marketplace row. `cache_dir`
    is where its install_recipe deposited the fetched content (e.g.
    a cloned git repo). This function reads manifests, upserts child
    rows, and marks absent-children OUTDATED.
    """
    paths = _discover_manifests(cache_dir)
    seen_slugs: set[str] = set()
    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []
    skipped: list[tuple[str, str]] = []

    source_slug = source_pack.slug

    # Fetch all children currently claimed by this source, in one query.
    existing_q = select(MarketplacePack).where(
        MarketplacePack.kind == MarketplacePackKind.DOCKER_IMAGE.value
    )
    existing = (await session.execute(existing_q)).scalars().all()
    children_by_slug = {
        r.slug: r
        for r in existing
        if (r.metadata_json or {}).get("source_slug") == source_slug
    }

    for path in paths:
        manifest, err = _parse_manifest_file(path)
        if manifest is None:
            skipped.append((str(path), err))
            continue
        cap = manifest.capability_name
        seen_slugs.add(cap)

        metadata_blob = {
            "capability_name": cap,
            "image": manifest.image,
            "argv_template": list(manifest.argv_template),
            "supports_kinds": sorted(manifest.supports_kinds),
            "timeout_s": manifest.timeout_s,
            "memory": manifest.memory,
            "cpus": manifest.cpus,
            "network": manifest.network,
            "run_as_user": manifest.run_as_user,
            "mount_path": manifest.mount_path,
            "read_only_root": manifest.read_only_root,
            "extra_env": {k: v for k, v in manifest.extra_env},
            "source_slug": source_slug,
            "source_path": str(path.relative_to(cache_dir))
            if cache_dir in path.parents or cache_dir == path.parent
            else path.name,
        }

        child = children_by_slug.get(cap)
        if child is None:
            # New row — AVAILABLE until the operator (or a worker task)
            # pulls the image. Lifecycle is owned by install_pack.
            child = MarketplacePack(
                slug=cap,
                name=cap,
                kind=MarketplacePackKind.DOCKER_IMAGE.value,
                state=MarketplacePackState.AVAILABLE.value,
                description=(
                    f"Auto-registered from template source "
                    f"'{source_slug}' · image {manifest.image}"
                )[:400],
                source_url=f"template-source://{source_slug}",
                install_recipe=f"docker pull {manifest.image}",
                metadata_json=metadata_blob,
            )
            session.add(child)
            added.append(cap)
        else:
            # Shape-compare — if anything changed, update metadata.
            existing_meta = dict(child.metadata_json or {})
            if existing_meta == metadata_blob:
                unchanged.append(cap)
                continue
            child.metadata_json = metadata_blob
            child.install_recipe = f"docker pull {manifest.image}"
            child.updated_at = utc_now()
            session.add(child)
            updated.append(cap)

    # Mark children that were in prior syncs but missing now as OUTDATED.
    outdated: list[str] = []
    for slug_, row in children_by_slug.items():
        if slug_ in seen_slugs:
            continue
        if row.state in (
            MarketplacePackState.OUTDATED.value,
            MarketplacePackState.DISABLED.value,
            MarketplacePackState.FAILED.value,
        ):
            continue
        row.state = MarketplacePackState.OUTDATED.value
        row.updated_at = utc_now()
        row.last_error = (
            f"missing from template-source '{source_slug}' as of "
            f"{utc_now().isoformat()}"
        )
        session.add(row)
        outdated.append(slug_)

    await session.commit()

    source_pack.last_refreshed_at = utc_now()
    source_pack.last_install_log = (
        f"template-source sync: +{len(added)} ~{len(updated)} "
        f"={len(unchanged)} -{len(outdated)} "
        f"(skipped {len(skipped)} bad manifests)"
    )
    session.add(source_pack)
    await session.commit()

    # New children land as AVAILABLE. Dispatch install_pack for each so
    # docker pull runs and loader picks them up (loader filters on
    # state=INSTALLED). Best-effort: a failed dispatch leaves the row
    # AVAILABLE for the operator to retry manually.
    for cap in added:
        try:
            _dispatch_pack_install(cap)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "sync_source: install dispatch for '%s' failed: %s",
                cap,
                exc,
            )

    return SyncReport(
        added=tuple(added),
        updated=tuple(updated),
        unchanged=tuple(unchanged),
        outdated=tuple(outdated),
        skipped=tuple(skipped),
    )


def _dispatch_pack_install(slug: str) -> None:
    """Thin wrapper over the celery dispatcher, isolated so tests
    can patch a single symbol."""
    from shared.services.celery_dispatch import dispatch_pack_install

    dispatch_pack_install(slug)


def sync_source_sync(
    session: Session,
    *,
    source_pack: MarketplacePack,
    cache_dir: Path,
) -> SyncReport:
    """Sync counterpart for Celery workers (sync session).

    Mirrors sync_source() exactly, line-for-line, against a synchronous
    SQLAlchemy Session — no await, no asyncio. Workers don't need to
    spin up an async engine just to run a manifest sync.
    """
    paths = _discover_manifests(cache_dir)
    seen_slugs: set[str] = set()
    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []
    skipped: list[tuple[str, str]] = []

    source_slug = source_pack.slug

    existing = (
        session.execute(
            select(MarketplacePack).where(
                MarketplacePack.kind == MarketplacePackKind.DOCKER_IMAGE.value
            )
        )
        .scalars()
        .all()
    )
    children_by_slug = {
        r.slug: r
        for r in existing
        if (r.metadata_json or {}).get("source_slug") == source_slug
    }

    for path in paths:
        manifest, err = _parse_manifest_file(path)
        if manifest is None:
            skipped.append((str(path), err))
            continue
        cap = manifest.capability_name
        seen_slugs.add(cap)
        metadata_blob = {
            "capability_name": cap,
            "image": manifest.image,
            "argv_template": list(manifest.argv_template),
            "supports_kinds": sorted(manifest.supports_kinds),
            "timeout_s": manifest.timeout_s,
            "memory": manifest.memory,
            "cpus": manifest.cpus,
            "network": manifest.network,
            "run_as_user": manifest.run_as_user,
            "mount_path": manifest.mount_path,
            "read_only_root": manifest.read_only_root,
            "extra_env": {k: v for k, v in manifest.extra_env},
            "source_slug": source_slug,
            "source_path": str(path.relative_to(cache_dir))
            if cache_dir in path.parents or cache_dir == path.parent
            else path.name,
        }
        child = children_by_slug.get(cap)
        if child is None:
            child = MarketplacePack(
                slug=cap,
                name=cap,
                kind=MarketplacePackKind.DOCKER_IMAGE.value,
                state=MarketplacePackState.AVAILABLE.value,
                description=(
                    f"Auto-registered from template source "
                    f"'{source_slug}' · image {manifest.image}"
                )[:400],
                source_url=f"template-source://{source_slug}",
                install_recipe=f"docker pull {manifest.image}",
                metadata_json=metadata_blob,
            )
            session.add(child)
            added.append(cap)
        else:
            if dict(child.metadata_json or {}) == metadata_blob:
                unchanged.append(cap)
                continue
            child.metadata_json = metadata_blob
            child.install_recipe = f"docker pull {manifest.image}"
            child.updated_at = utc_now()
            session.add(child)
            updated.append(cap)

    outdated: list[str] = []
    for slug_, row in children_by_slug.items():
        if slug_ in seen_slugs:
            continue
        if row.state in (
            MarketplacePackState.OUTDATED.value,
            MarketplacePackState.DISABLED.value,
            MarketplacePackState.FAILED.value,
        ):
            continue
        row.state = MarketplacePackState.OUTDATED.value
        row.updated_at = utc_now()
        row.last_error = (
            f"missing from template-source '{source_slug}' as of "
            f"{utc_now().isoformat()}"
        )
        session.add(row)
        outdated.append(slug_)

    session.commit()
    source_pack.last_refreshed_at = utc_now()
    source_pack.last_install_log = (
        (source_pack.last_install_log or "")
        + "\n"
        + f"template-source sync: +{len(added)} ~{len(updated)} "
        f"={len(unchanged)} -{len(outdated)} "
        f"(skipped {len(skipped)} bad manifests)"
    )[-8192:]
    session.add(source_pack)
    session.commit()

    for cap in added:
        try:
            _dispatch_pack_install(cap)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "sync_source_sync: install dispatch for '%s' failed: %s",
                cap,
                exc,
            )

    return SyncReport(
        added=tuple(added),
        updated=tuple(updated),
        unchanged=tuple(unchanged),
        outdated=tuple(outdated),
        skipped=tuple(skipped),
    )
