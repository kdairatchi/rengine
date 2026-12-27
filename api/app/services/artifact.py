"""Artifact service — composes Ingestor + SubtypeDetector with DB persistence.

Keeps the ingest/detect pipeline as pure functions that work without a DB
(tests cover that path in `tests/services/test_artifact_ingest.py`); THIS
layer adds the `Binary` + `BinaryTargetLink` persistence.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.artifacts import ArtifactKind
from shared.models.binary import Binary, BinaryTargetLink
from shared.services.artifact_ingest import (
    FileUploadIngestor,
    LocalPathIngestor,
    MagicByteDetector,
    URLIngestor,
)
from shared.services.artifact_ingest.base import IngestedBlob, SubtypeDetector
from shared.services.artifact_ingest.ingest import (
    FileUploadSource,
    LocalPathSource,
    URLSource,
)


@dataclass(frozen=True, slots=True)
class IngestResult:
    """Return of `ArtifactService.ingest_*`."""

    binary: Binary
    link: BinaryTargetLink
    was_new_blob: bool
    was_new_link: bool


class ArtifactService:
    """Composes ingest + detect + DB persist.

    One instance per request; the `AsyncSession` is request-scoped per
    reNgine's existing convention.
    """

    def __init__(
        self,
        session: AsyncSession,
        media_root: Path,
        detector: SubtypeDetector | None = None,
    ) -> None:
        self.session = session
        self.media_root = media_root
        self.detector = detector or MagicByteDetector()

    # ---- public API ----
    async def ingest_upload(
        self,
        file_obj: object,
        target_id: uuid.UUID,
        original_filename: str = "",
    ) -> IngestResult:
        ingestor = FileUploadIngestor(self.media_root)
        blob = ingestor.ingest(
            FileUploadSource(file_obj, original_filename or "upload")
        )
        return await self._link(blob, target_id, original_filename)

    async def ingest_local_path(
        self,
        local_path: Path,
        target_id: uuid.UUID,
    ) -> IngestResult:
        ingestor = LocalPathIngestor(self.media_root)
        blob = ingestor.ingest(LocalPathSource(local_path))
        return await self._link(blob, target_id, local_path.name)

    async def ingest_url(
        self,
        url: str,
        target_id: uuid.UUID,
        headers: dict | None = None,
    ) -> IngestResult:
        ingestor = URLIngestor(self.media_root)
        blob = ingestor.ingest(URLSource(url, headers=headers))
        return await self._link(blob, target_id, url.rsplit("/", 1)[-1])

    # ---- internals ----
    async def _link(
        self,
        blob: IngestedBlob,
        target_id: uuid.UUID,
        original_filename: str,
    ) -> IngestResult:
        binary, was_new_blob = await self._upsert_binary(blob, original_filename)
        link, was_new_link = await self._upsert_link(binary, target_id, blob.origin)
        # The project's get_session dep closes without committing; services
        # that persist their own rows must commit. Without this the blob
        # stays on disk but no Binary/BinaryTargetLink row survives the
        # request — the symptom is a 201 response and an empty binaries
        # table (caught end-to-end on 2026-12-27 upload).
        await self.session.commit()
        return IngestResult(
            binary=binary,
            link=link,
            was_new_blob=was_new_blob,
            was_new_link=was_new_link,
        )

    async def _upsert_binary(
        self, blob: IngestedBlob, original_filename: str
    ) -> tuple[Binary, bool]:
        result = await self.session.execute(
            select(Binary).where(Binary.sha256 == blob.sha256)
        )
        existing = result.scalar_one_or_none()
        if existing:
            # Idempotent: identical bytes = same row, refresh last_seen only
            from shared.utils.datetime import utc_now

            existing.last_seen = utc_now()
            self.session.add(existing)
            await self.session.flush()
            return existing, False

        detect_result = self.detector.detect(blob)
        row = Binary(
            sha256=blob.sha256,
            kind=detect_result.kind.value,
            arch=detect_result.arch,
            original_filename=original_filename[:512],
            size_bytes=blob.size,
            detector_confidence=detect_result.confidence,
            detector_reasons=list(detect_result.reasons),
        )
        self.session.add(row)
        await self.session.flush()
        return row, True

    async def _upsert_link(
        self, binary: Binary, target_id: uuid.UUID, origin: str
    ) -> tuple[BinaryTargetLink, bool]:
        result = await self.session.execute(
            select(BinaryTargetLink).where(
                BinaryTargetLink.binary_id == binary.id,
                BinaryTargetLink.target_id == target_id,
            )
        )
        existing = result.scalar_one_or_none()
        if existing:
            return existing, False

        link = BinaryTargetLink(
            binary_id=binary.id,
            target_id=target_id,
            origin=origin[:1024],
        )
        self.session.add(link)
        await self.session.flush()
        return link, True

    async def binaries_for_target(self, target_id: uuid.UUID) -> list[Binary]:
        result = await self.session.execute(
            select(Binary)
            .join(BinaryTargetLink, BinaryTargetLink.binary_id == Binary.id)
            .where(BinaryTargetLink.target_id == target_id)
            .order_by(Binary.first_seen.desc())
        )
        return list(result.scalars().all())

    async def targets_for_binary(self, binary_id: uuid.UUID) -> list[uuid.UUID]:
        result = await self.session.execute(
            select(BinaryTargetLink.target_id).where(
                BinaryTargetLink.binary_id == binary_id
            )
        )
        return [row for row in result.scalars().all()]
