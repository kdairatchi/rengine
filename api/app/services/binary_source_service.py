"""BinarySource persistence + UI-chip composition.

Pairs with `shared.services.binary_sources.detect_sources` (the pure
auto-detector) + `shared.models.binary_source.BinarySource` (the row).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.artifacts import ArtifactKind
from shared.models.binary import Binary
from shared.models.binary_source import (
    UI_CHIP_KINDS,
    BinarySource,
    BinarySourceConfidence,
    BinarySourceKind,
    BinarySourceProvider,
)
from shared.services.binary_sources import DetectedSource, detect_sources
from shared.utils.datetime import utc_now


@dataclass(frozen=True, slots=True)
class UiChip:
    kind: str
    present: bool
    url: str | None
    provider: str | None
    confidence: str | None


class BinarySourceService:
    """Attaches, lists, and auto-detects source links for a Binary."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def attach(
        self,
        *,
        binary_id: uuid.UUID,
        kind: BinarySourceKind,
        provider: BinarySourceProvider,
        url: str,
        confidence: BinarySourceConfidence = BinarySourceConfidence.OPERATOR_VERIFIED,
        added_by: str | None = None,
    ) -> BinarySource:
        row = BinarySource(
            binary_id=binary_id,
            kind=kind.value,
            provider=provider.value,
            url=url,
            confidence=confidence.value,
            added_by=added_by,
            added_at=utc_now(),
        )
        self.session.add(row)
        return row

    async def list_for_binary(self, binary_id: uuid.UUID) -> list[BinarySource]:
        rows = await self.session.execute(
            select(BinarySource)
            .where(BinarySource.binary_id == binary_id)
            .order_by(BinarySource.added_at.asc())
        )
        return list(rows.scalars().all())

    async def ui_chips(self, binary_id: uuid.UUID) -> list[UiChip]:
        """One chip per `UI_CHIP_KINDS`, each absent-aware for the UI.

        Multiple rows of the same kind → we return the operator-verified
        one first, falling back to auto_detected. Absent kinds get an
        `is_absent` chip with url=None so the UI can grey it out.
        """
        rows = await self.list_for_binary(binary_id)
        by_kind: dict[str, list[BinarySource]] = {}
        for r in rows:
            by_kind.setdefault(r.kind, []).append(r)
        out: list[UiChip] = []
        for kind in UI_CHIP_KINDS:
            matching = by_kind.get(kind.value, [])
            if not matching:
                out.append(
                    UiChip(
                        kind=kind.value,
                        present=False,
                        url=None,
                        provider=None,
                        confidence=None,
                    )
                )
                continue
            # Prefer operator_verified over auto_detected
            matching.sort(
                key=lambda r: (
                    0
                    if r.confidence
                    == BinarySourceConfidence.OPERATOR_VERIFIED.value
                    else 1
                )
            )
            chosen = matching[0]
            out.append(
                UiChip(
                    kind=kind.value,
                    present=True,
                    url=chosen.url,
                    provider=chosen.provider,
                    confidence=chosen.confidence,
                )
            )
        return out

    async def auto_detect_and_persist(
        self,
        *,
        binary: Binary,
        blob_path: Path,
        extras: dict[str, Any] | None = None,
        max_bytes: int = 50 * 1024 * 1024,
    ) -> list[BinarySource]:
        """Auto-detect sources from the blob + persist new ones.

        Dedup: never persists a (binary_id, url) that already exists.
        """
        kind = ArtifactKind(binary.kind) if binary.kind else ArtifactKind.UNKNOWN
        try:
            data = blob_path.read_bytes()[:max_bytes]
        except OSError:
            return []
        detected = detect_sources(kind, data, extras=extras or {})
        if not detected:
            return []
        existing_urls = {r.url for r in await self.list_for_binary(binary.id)}
        persisted: list[BinarySource] = []
        for d in detected:
            if d.url in existing_urls:
                continue
            row = BinarySource(
                binary_id=binary.id,
                kind=d.kind.value,
                provider=d.provider.value,
                url=d.url,
                confidence=d.confidence.value,
                added_by="auto_detector",
                added_at=utc_now(),
            )
            self.session.add(row)
            persisted.append(row)
            existing_urls.add(d.url)
        return persisted
