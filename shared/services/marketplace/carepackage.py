"""T-105 — Carepackage discovery service.

An installed CAREPACKAGE pack drops a manifest.json under
`$MEDIA_ROOT/carepackages/<slug>/`. This module surfaces those
manifests to downstream stages (android_runtime, mobile_apps) so they
can choose a frida gadget / script / redroid image bundle without
depending on marketplace internals.

Discovery is read-only and skip-on-error: a malformed manifest is
logged and the pack is excluded, never crashes the stage.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.retention import MEDIA_ROOT
from shared.logging import get_logger
from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackKind,
    MarketplacePackState,
)

logger = get_logger(__name__)

_MANIFEST_NAME_DEFAULT = "manifest.json"


@dataclass(frozen=True, slots=True)
class Carepackage:
    """One installed carepackage discovered from disk."""

    slug: str
    root: Path
    redroid_image: str | None
    frida_gadget_path: Path | None
    frida_scripts: tuple[Path, ...]
    android_profile: str | None
    raw_manifest: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "slug": self.slug,
            "root": str(self.root),
            "redroid_image": self.redroid_image,
            "frida_gadget_path": (
                str(self.frida_gadget_path) if self.frida_gadget_path else None
            ),
            "frida_scripts": [str(p) for p in self.frida_scripts],
            "android_profile": self.android_profile,
        }


def _resolve_carepackage_from_disk(
    slug: str,
    root: Path,
    manifest_filename: str = _MANIFEST_NAME_DEFAULT,
) -> Carepackage | None:
    """Read the on-disk manifest and build a Carepackage.

    Returns None if the manifest is missing or malformed — logged, not
    raised, so a bad pack doesn't bring down the whole stage.
    """
    manifest_path = root / manifest_filename
    if not manifest_path.is_file():
        logger.info(
            "carepackage %s: no manifest at %s — skipped", slug, manifest_path
        )
        return None
    try:
        data = json.loads(manifest_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning(
            "carepackage %s: unreadable manifest %s: %s",
            slug,
            manifest_path,
            exc,
        )
        return None
    if not isinstance(data, dict):
        logger.warning(
            "carepackage %s: manifest root is not an object", slug
        )
        return None

    gadget_name = data.get("frida_gadget") or data.get("gadget")
    gadget_path = (root / gadget_name) if gadget_name else None
    if gadget_path and not gadget_path.exists():
        logger.warning(
            "carepackage %s: declared gadget %s missing on disk",
            slug,
            gadget_path,
        )
        gadget_path = None

    script_names = data.get("frida_scripts") or []
    scripts: list[Path] = []
    for name in script_names if isinstance(script_names, list) else []:
        p = root / str(name)
        if p.is_file():
            scripts.append(p)
        else:
            logger.info(
                "carepackage %s: script %s missing on disk — skipped",
                slug,
                p,
            )

    return Carepackage(
        slug=slug,
        root=root,
        redroid_image=data.get("redroid_image"),
        frida_gadget_path=gadget_path,
        frida_scripts=tuple(scripts),
        android_profile=data.get("android_profile"),
        raw_manifest=data,
    )


async def installed_carepackages(
    session: AsyncSession,
    media_root: Path = MEDIA_ROOT,
) -> list[Carepackage]:
    """Return every INSTALLED carepackage discovered from disk."""
    q = select(MarketplacePack).where(
        MarketplacePack.kind == MarketplacePackKind.CAREPACKAGE.value,
        MarketplacePack.state == MarketplacePackState.INSTALLED.value,
    )
    rows = (await session.execute(q)).scalars().all()
    out: list[Carepackage] = []
    for row in rows:
        root = media_root / "carepackages" / row.slug
        if not root.is_dir():
            logger.warning(
                "carepackage %s marked INSTALLED but %s is missing — "
                "the install recipe probably failed to create it",
                row.slug,
                root,
            )
            continue
        manifest_name = (row.metadata_json or {}).get(
            "manifest_path", _MANIFEST_NAME_DEFAULT
        )
        cp = _resolve_carepackage_from_disk(row.slug, root, manifest_name)
        if cp is not None:
            out.append(cp)
    return out


async def doctor_carepackage(
    session: AsyncSession,
    slug: str,
    media_root: Path = MEDIA_ROOT,
) -> tuple[str, str]:
    """Health probe for one carepackage pack.

    Returns (health, detail) where health is one of HEALTHY, DEGRADED,
    UNHEALTHY. Called by the marketplace doctor tick for every
    installed CAREPACKAGE row.
    """
    row = (
        await session.execute(
            select(MarketplacePack).where(MarketplacePack.slug == slug)
        )
    ).scalar_one_or_none()
    if row is None or row.kind != MarketplacePackKind.CAREPACKAGE.value:
        return "unknown", "not a carepackage row"
    root = media_root / "carepackages" / slug
    if not root.is_dir():
        return "unhealthy", f"missing on disk: {root}"
    manifest_name = (row.metadata_json or {}).get(
        "manifest_path", _MANIFEST_NAME_DEFAULT
    )
    cp = _resolve_carepackage_from_disk(slug, root, manifest_name)
    if cp is None:
        return "unhealthy", "manifest missing or malformed"
    # Degraded: declared assets missing but some still present.
    declared_scripts = (row.metadata_json or {}).get("frida_scripts") or []
    if declared_scripts and len(cp.frida_scripts) < len(declared_scripts):
        return (
            "degraded",
            f"{len(cp.frida_scripts)}/{len(declared_scripts)} declared "
            f"scripts present",
        )
    if (row.metadata_json or {}).get("frida_gadget_url") and cp.frida_gadget_path is None:
        return "degraded", "frida gadget declared but missing on disk"
    return "healthy", "carepackage ready"
