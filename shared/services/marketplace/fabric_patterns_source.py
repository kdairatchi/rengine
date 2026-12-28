"""[sidecar-ok: Fabric-patterns format of the TEMPLATE_SOURCE sync — sibling to template_source, same lifecycle semantics, no parallel row store.]

Sync a TEMPLATE_SOURCE pack of `source_format=fabric-patterns` into
child AI_PROVIDER marketplace rows, one per Fabric pattern directory.

A Fabric patterns repo (danielmiessler/fabric is the canonical one)
exposes each pattern as a directory whose primary file is
`system.md` — the prompt Fabric feeds the model. For every such
directory we find under the source's cache, we upsert an
AI_PROVIDER row with `runner_type=fabric` and
`fabric_pattern=<dir-name>`, so the Fabric runner provider picks it
up on scan.

Same lifecycle shape as `template_source.sync_source` — new rows go
AVAILABLE, existing rows get their metadata refreshed, rows that
disappear from the repo go OUTDATED. Unchanged rows are reported
as such to keep the UX of the sync summary identical.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.orm import Session

    from shared.models.marketplace import MarketplacePack

logger = logging.getLogger(__name__)


# Pattern directory walk cap. Fabric ships ~250 patterns today; the
# cap exists so a runaway repo (symlink cycle, fork with a million
# dirs) cannot flood the marketplace_packs table.
_MAX_PATTERNS_PER_SOURCE = 1000

_DEFAULT_PATTERNS_SUBDIR = "patterns"
_DEFAULT_FABRIC_IMAGE = "kayvan/fabric:latest"

# Fabric pattern dir names are snake_case; we validate before use so
# an attacker-controlled repo can't inject a strange slug.
_PATTERN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


@dataclass(frozen=True, slots=True)
class FabricSyncReport:
    added: tuple[str, ...] = field(default_factory=tuple)
    updated: tuple[str, ...] = field(default_factory=tuple)
    unchanged: tuple[str, ...] = field(default_factory=tuple)
    outdated: tuple[str, ...] = field(default_factory=tuple)
    skipped: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    @property
    def total(self) -> int:
        return (
            len(self.added) + len(self.updated) + len(self.unchanged)
        )


def _discover_patterns(
    cache_dir: Path, patterns_subdir: str
) -> list[Path]:
    """Walk `<cache_dir>/<patterns_subdir>/*` for pattern directories
    that contain a readable `system.md`. Capped at
    _MAX_PATTERNS_PER_SOURCE."""
    root = cache_dir / patterns_subdir
    if not root.exists() or not root.is_dir():
        return []
    found: list[Path] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        system_md = entry / "system.md"
        if not system_md.is_file():
            continue
        found.append(entry)
        if len(found) >= _MAX_PATTERNS_PER_SOURCE:
            break
    return found


def _read_pattern_description(pattern_dir: Path) -> str:
    """First non-heading paragraph from system.md, trimmed to the
    400-char description cap. Falls back to a generic string if the
    file is empty or unreadable."""
    system_md = pattern_dir / "system.md"
    try:
        text = system_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f"Fabric pattern: {pattern_dir.name}"
    # Skip front-matter / heading lines; take the first paragraph.
    para: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if para:
                break
            continue
        if stripped.startswith("#"):
            continue
        para.append(stripped)
        if sum(len(p) for p in para) > 400:
            break
    blurb = " ".join(para).strip()
    if not blurb:
        blurb = f"Fabric pattern: {pattern_dir.name}"
    return blurb[:400]


def _pack_slug_for_pattern(source_slug: str, pattern_name: str) -> str:
    """Child pack slug shape: `<source_slug>.<pattern_name>`.
    source_slug is operator-controlled, pattern_name is validated
    upstream, both are safe characters only."""
    return f"{source_slug}.{pattern_name}"


def _metadata_blob_for_pattern(
    *,
    source_slug: str,
    pattern_name: str,
    pattern_dir: Path,
    cache_dir: Path,
    image: str,
    timeout_s: int,
) -> dict:
    """What lands in the child pack's metadata_json. Mirrors the
    container-manifest shape where fields overlap."""
    return {
        "runner_type": "fabric",
        "fabric_pattern": pattern_name,
        "fabric_image": image,
        "fabric_timeout_s": timeout_s,
        "source_slug": source_slug,
        "source_path": str(pattern_dir.relative_to(cache_dir))
        if cache_dir in pattern_dir.parents or cache_dir == pattern_dir.parent
        else pattern_dir.name,
    }


def _resolve_source_params(
    source_pack: "MarketplacePack",
) -> tuple[str, str, int]:
    """Read the operator-tunable knobs out of source_pack.metadata_json.
    All three have safe defaults so a vanilla
    danielmiessler/fabric clone works with no extra config."""
    meta = source_pack.metadata_json or {}
    subdir = str(meta.get("patterns_subdir", _DEFAULT_PATTERNS_SUBDIR))
    image = str(meta.get("fabric_image", _DEFAULT_FABRIC_IMAGE))
    try:
        timeout_s = int(meta.get("fabric_timeout_s", 180))
    except (TypeError, ValueError):
        timeout_s = 180
    return subdir, image, max(10, min(timeout_s, 1800))


async def sync_source(
    session: "AsyncSession",
    *,
    source_pack: "MarketplacePack",
    cache_dir: Path,
) -> FabricSyncReport:
    """Async counterpart used by the API route handler."""
    from sqlmodel import select

    from shared.models.marketplace import (
        MarketplacePack,
        MarketplacePackKind,
        MarketplacePackState,
    )
    from shared.utils.datetime import utc_now

    subdir, image, timeout_s = _resolve_source_params(source_pack)
    pattern_dirs = _discover_patterns(cache_dir, subdir)
    seen_slugs: set[str] = set()
    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []
    skipped: list[tuple[str, str]] = []
    source_slug = source_pack.slug

    existing_q = select(MarketplacePack).where(
        MarketplacePack.kind == MarketplacePackKind.AI_PROVIDER.value
    )
    existing = (await session.execute(existing_q)).scalars().all()
    children_by_slug = {
        r.slug: r
        for r in existing
        if (r.metadata_json or {}).get("source_slug") == source_slug
    }

    for pattern_dir in pattern_dirs:
        pattern_name = pattern_dir.name
        if not _PATTERN_NAME_RE.match(pattern_name):
            skipped.append(
                (str(pattern_dir), f"invalid pattern name {pattern_name!r}")
            )
            continue
        child_slug = _pack_slug_for_pattern(source_slug, pattern_name)
        seen_slugs.add(child_slug)

        blurb = _read_pattern_description(pattern_dir)
        metadata_blob = _metadata_blob_for_pattern(
            source_slug=source_slug,
            pattern_name=pattern_name,
            pattern_dir=pattern_dir,
            cache_dir=cache_dir,
            image=image,
            timeout_s=timeout_s,
        )

        child = children_by_slug.get(child_slug)
        if child is None:
            child = MarketplacePack(
                slug=child_slug,
                name=f"Fabric · {pattern_name}",
                kind=MarketplacePackKind.AI_PROVIDER.value,
                state=MarketplacePackState.AVAILABLE.value,
                description=blurb,
                source_url=f"template-source://{source_slug}",
                install_recipe=f"docker pull {image}",
                metadata_json=metadata_blob,
            )
            session.add(child)
            added.append(child_slug)
        else:
            if (
                dict(child.metadata_json or {}) == metadata_blob
                and (child.description or "") == blurb
            ):
                unchanged.append(child_slug)
                continue
            child.metadata_json = metadata_blob
            child.description = blurb
            child.install_recipe = f"docker pull {image}"
            child.updated_at = utc_now()
            session.add(child)
            updated.append(child_slug)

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
            f"missing from fabric-patterns source '{source_slug}' as of "
            f"{utc_now().isoformat()}"
        )
        session.add(row)
        outdated.append(slug_)

    await session.commit()

    source_pack.last_refreshed_at = utc_now()
    source_pack.last_install_log = (
        f"fabric-patterns sync: +{len(added)} ~{len(updated)} "
        f"={len(unchanged)} -{len(outdated)} "
        f"(skipped {len(skipped)} invalid patterns)"
    )
    session.add(source_pack)
    await session.commit()

    # Children land AVAILABLE. Dispatch install for the first few so
    # the image pulls happen promptly — all children share the same
    # image so after the first pull the rest are fast no-ops. We cap
    # the burst at 8 so a 250-pattern catalogue doesn't flood the
    # queue in one API tick.
    for cap in added[:8]:
        try:
            _dispatch_pack_install(cap)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "fabric-patterns sync: install dispatch for '%s' failed: %s",
                cap,
                exc,
            )

    return FabricSyncReport(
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
    session: "Session",
    *,
    source_pack: "MarketplacePack",
    cache_dir: Path,
) -> FabricSyncReport:
    """Sync counterpart used by the Celery worker. Mirrors sync_source
    line-for-line against a synchronous SQLAlchemy Session so workers
    don't spin up an async engine for a manifest walk."""
    from sqlmodel import select

    from shared.models.marketplace import (
        MarketplacePack,
        MarketplacePackKind,
        MarketplacePackState,
    )
    from shared.utils.datetime import utc_now

    subdir, image, timeout_s = _resolve_source_params(source_pack)
    pattern_dirs = _discover_patterns(cache_dir, subdir)
    seen_slugs: set[str] = set()
    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []
    skipped: list[tuple[str, str]] = []
    source_slug = source_pack.slug

    existing = (
        session.execute(
            select(MarketplacePack).where(
                MarketplacePack.kind
                == MarketplacePackKind.AI_PROVIDER.value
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

    for pattern_dir in pattern_dirs:
        pattern_name = pattern_dir.name
        if not _PATTERN_NAME_RE.match(pattern_name):
            skipped.append(
                (str(pattern_dir), f"invalid pattern name {pattern_name!r}")
            )
            continue
        child_slug = _pack_slug_for_pattern(source_slug, pattern_name)
        seen_slugs.add(child_slug)
        blurb = _read_pattern_description(pattern_dir)
        metadata_blob = _metadata_blob_for_pattern(
            source_slug=source_slug,
            pattern_name=pattern_name,
            pattern_dir=pattern_dir,
            cache_dir=cache_dir,
            image=image,
            timeout_s=timeout_s,
        )
        child = children_by_slug.get(child_slug)
        if child is None:
            child = MarketplacePack(
                slug=child_slug,
                name=f"Fabric · {pattern_name}",
                kind=MarketplacePackKind.AI_PROVIDER.value,
                state=MarketplacePackState.AVAILABLE.value,
                description=blurb,
                source_url=f"template-source://{source_slug}",
                install_recipe=f"docker pull {image}",
                metadata_json=metadata_blob,
            )
            session.add(child)
            added.append(child_slug)
        else:
            if (
                dict(child.metadata_json or {}) == metadata_blob
                and (child.description or "") == blurb
            ):
                unchanged.append(child_slug)
                continue
            child.metadata_json = metadata_blob
            child.description = blurb
            child.install_recipe = f"docker pull {image}"
            child.updated_at = utc_now()
            session.add(child)
            updated.append(child_slug)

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
            f"missing from fabric-patterns source '{source_slug}' as of "
            f"{utc_now().isoformat()}"
        )
        session.add(row)
        outdated.append(slug_)

    session.commit()
    source_pack.last_refreshed_at = utc_now()
    source_pack.last_install_log = (
        (source_pack.last_install_log or "")
        + "\n"
        + f"fabric-patterns sync: +{len(added)} ~{len(updated)} "
        f"={len(unchanged)} -{len(outdated)} "
        f"(skipped {len(skipped)} invalid patterns)"
    )[-8192:]
    session.add(source_pack)
    session.commit()

    for cap in added[:8]:
        try:
            _dispatch_pack_install(cap)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "fabric-patterns sync_sync: install dispatch '%s' failed: %s",
                cap,
                exc,
            )

    return FabricSyncReport(
        added=tuple(added),
        updated=tuple(updated),
        unchanged=tuple(unchanged),
        outdated=tuple(outdated),
        skipped=tuple(skipped),
    )
