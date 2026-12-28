"""[sidecar-ok: Format discriminator for TEMPLATE_SOURCE sync — one entry point, dispatches to the format-specific sync by source_pack.metadata_json.source_format.]

Thin dispatcher for TEMPLATE_SOURCE packs. Reads
`source_pack.metadata_json.source_format` and calls the right
format-specific `sync_source` / `sync_source_sync` function.

Formats today:

  - "container-manifests" (default, backwards-compatible) — each
    `*.manifest.json` becomes a DOCKER_IMAGE child pack. This is
    what `template_source.py` has done since day one.

  - "fabric-patterns" — each `patterns/*/system.md` directory
    becomes an AI_PROVIDER child pack whose fabric_pattern name is
    the directory name.

A format we don't know gets a clear error that names what was asked
and what is supported, so the operator sees it immediately in
`last_install_log` instead of a silent empty sync.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Union

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.orm import Session

    from shared.models.marketplace import MarketplacePack


# What the dispatchers return. Both formats produce reports with
# the same five tuples; the aggregate type here lets callers depend
# on one shape even when the underlying type is FabricSyncReport or
# the container-manifest SyncReport.
@dataclass(frozen=True, slots=True)
class SourceSyncReport:
    added: tuple[str, ...] = field(default_factory=tuple)
    updated: tuple[str, ...] = field(default_factory=tuple)
    unchanged: tuple[str, ...] = field(default_factory=tuple)
    outdated: tuple[str, ...] = field(default_factory=tuple)
    skipped: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    format: str = "container-manifests"

    @property
    def total(self) -> int:
        return (
            len(self.added) + len(self.updated) + len(self.unchanged)
        )


SUPPORTED_FORMATS = ("container-manifests", "fabric-patterns")


def _resolve_format(source_pack: "MarketplacePack") -> str:
    """Operator sets this in the source pack's metadata_json when
    they create it. Default = "container-manifests" so every pre-
    existing source keeps working unchanged."""
    meta = source_pack.metadata_json or {}
    fmt = str(meta.get("source_format", "container-manifests"))
    return fmt


async def sync_source(
    session: "AsyncSession",
    *,
    source_pack: "MarketplacePack",
    cache_dir: Path,
) -> SourceSyncReport:
    """Async dispatcher — used by the API route."""
    fmt = _resolve_format(source_pack)
    if fmt == "container-manifests":
        from shared.services.marketplace.template_source import (
            sync_source as _template_sync,
        )

        rep = await _template_sync(
            session, source_pack=source_pack, cache_dir=cache_dir
        )
        return SourceSyncReport(
            added=rep.added,
            updated=rep.updated,
            unchanged=rep.unchanged,
            outdated=rep.outdated,
            skipped=rep.skipped,
            format=fmt,
        )
    if fmt == "fabric-patterns":
        from shared.services.marketplace.fabric_patterns_source import (
            sync_source as _fabric_sync,
        )

        rep = await _fabric_sync(
            session, source_pack=source_pack, cache_dir=cache_dir
        )
        return SourceSyncReport(
            added=rep.added,
            updated=rep.updated,
            unchanged=rep.unchanged,
            outdated=rep.outdated,
            skipped=rep.skipped,
            format=fmt,
        )
    raise ValueError(
        f"unknown source_format {fmt!r}; supported: "
        + ", ".join(SUPPORTED_FORMATS)
    )


def sync_source_sync(
    session: "Session",
    *,
    source_pack: "MarketplacePack",
    cache_dir: Path,
) -> SourceSyncReport:
    """Sync dispatcher — used by the Celery worker's install_pack."""
    fmt = _resolve_format(source_pack)
    if fmt == "container-manifests":
        from shared.services.marketplace.template_source import (
            sync_source_sync as _template_sync_sync,
        )

        rep = _template_sync_sync(
            session, source_pack=source_pack, cache_dir=cache_dir
        )
        return SourceSyncReport(
            added=rep.added,
            updated=rep.updated,
            unchanged=rep.unchanged,
            outdated=rep.outdated,
            skipped=rep.skipped,
            format=fmt,
        )
    if fmt == "fabric-patterns":
        from shared.services.marketplace.fabric_patterns_source import (
            sync_source_sync as _fabric_sync_sync,
        )

        rep = _fabric_sync_sync(
            session, source_pack=source_pack, cache_dir=cache_dir
        )
        return SourceSyncReport(
            added=rep.added,
            updated=rep.updated,
            unchanged=rep.unchanged,
            outdated=rep.outdated,
            skipped=rep.skipped,
            format=fmt,
        )
    raise ValueError(
        f"unknown source_format {fmt!r}; supported: "
        + ", ".join(SUPPORTED_FORMATS)
    )
