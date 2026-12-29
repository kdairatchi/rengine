"""Artifact service — composes Ingestor + SubtypeDetector with DB persistence.

Keeps the ingest/detect pipeline as pure functions that work without a DB
(tests cover that path in `tests/services/test_artifact_ingest.py`); THIS
layer adds the `Binary` + `BinaryTargetLink` persistence and, since ticket
35, auto-fires the cheap ingest-time analysis seams: `BinarySource`
auto-detection + `ArtifactProvider` finding emission (logged — see
`BinaryFinding` design ticket for persistence).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from app.services.binary_finding import BinaryFindingService
from app.services.binary_source_service import BinarySourceService
from shared.definitions.artifacts import ArtifactKind
from shared.enums.target import TargetType
from shared.models.binary import Binary, BinaryTargetLink
from shared.models.project import Project
from shared.models.target import Target
from shared.services.artifact_ingest import (
    FileUploadIngestor,
    LocalPathIngestor,
    PackageAwareDetector,
    URLIngestor,
)
from shared.services.artifact_ingest.base import IngestedBlob, SubtypeDetector
from shared.services.artifact_ingest.ingest import (
    FileUploadSource,
    LocalPathSource,
    URLSource,
)
from stages.artifact_analysis.providers.apk_manifest import ApkManifestProvider
from stages.artifact_analysis.providers.mitigation_audit import (
    ElfMitigationAuditProvider,
)
from stages.artifact_analysis.providers.strings_secrets import StringsSecretsProvider
from stages.artifact_analysis.stage import analyze_blob

logger = logging.getLogger(__name__)

# Providers that run cheaply on ingest without needing external binaries
# or a scan context. The `rea_release_exposure` provider is NOT in here
# because it shells out to a subprocess and is scan-scoped by design.
_INGEST_TIME_PROVIDERS = (
    ElfMitigationAuditProvider(),
    StringsSecretsProvider(),
    ApkManifestProvider(),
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
        self.detector = detector or PackageAwareDetector()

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

    async def ingest_upload_as_target(
        self,
        file_obj: object,
        project_slug: str,
        user_id: str,
        original_filename: str = "",
    ) -> tuple[IngestResult, Target]:
        """Ingest a file AND create a standalone Target row from it.

        The blob is ingested first (so we know its ArtifactKind), then a
        Target of type BINARY/APK is created with the filename or sha256
        as target_value, and the Binary is linked to it. The result is
        the normal IngestResult plus the new Target so the caller can
        redirect to its detail page.

        Used for the "add a binary / APK as a seed" flow — the fork's
        TargetType enum has had BINARY/APK values since day one but no
        code path created rows of those kinds. This method is that path.
        """
        ingestor = FileUploadIngestor(self.media_root)
        blob = ingestor.ingest(
            FileUploadSource(file_obj, original_filename or "upload")
        )
        target = await self._create_artifact_target(
            blob, project_slug, user_id, original_filename
        )
        ingest = await self._link(blob, target.id, original_filename)
        return ingest, target

    async def ingest_url_as_target(
        self,
        url: str,
        project_slug: str,
        user_id: str,
        headers: dict | None = None,
    ) -> tuple[IngestResult, Target]:
        """URL-fetch sibling of ingest_upload_as_target."""
        ingestor = URLIngestor(self.media_root)
        blob = ingestor.ingest(URLSource(url, headers=headers))
        filename = url.rsplit("/", 1)[-1] or "download"
        target = await self._create_artifact_target(
            blob, project_slug, user_id, filename
        )
        ingest = await self._link(blob, target.id, filename)
        return ingest, target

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
    async def _create_artifact_target(
        self,
        blob: IngestedBlob,
        project_slug: str,
        user_id: str,
        filename: str,
    ) -> Target:
        """Create a Target row for a freshly-ingested artifact blob.

        TargetType is derived from the blob's ArtifactKind: APK → APK,
        everything else → BINARY. target_value is the filename when one
        is present, otherwise the sha256 short-hash (the uniqueness
        constraint is per (target_value, project_id) so same-name binary
        in a different project is fine).
        """
        project = (
            await self.session.execute(
                select(Project).where(Project.slug == project_slug)
            )
        ).scalar_one_or_none()
        if project is None:
            # Fail loud — the route layer validates project access before
            # calling us; a slug missing here is a programming error, not
            # bad input.
            raise LookupError(f"project '{project_slug}' not found")

        kind = ArtifactKind(blob.kind) if blob.kind else ArtifactKind.UNKNOWN
        target_type = (
            TargetType.APK if kind == ArtifactKind.APK else TargetType.BINARY
        )
        value = (filename or f"{blob.sha256[:12]}").strip()[:200] or blob.sha256[:12]

        # Dedupe against the project's existing targets by (value, project).
        existing = (
            await self.session.execute(
                select(Target).where(
                    Target.target_value == value,
                    Target.project_id == project.id,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        target = Target(
            target_value=value,
            target_type=target_type,
            project_id=project.id,
            created_by=user_id,
        )
        self.session.add(target)
        await self.session.flush()
        return target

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

        # Ticket 35 — auto-fire the cheap ingest-time analysis seams on
        # NEW blobs only. Idempotent re-uploads skip (sources + findings
        # on a given sha256 are already populated).
        if was_new_blob:
            await self._run_ingest_time_analysis(blob, binary)

        return IngestResult(
            binary=binary,
            link=link,
            was_new_blob=was_new_blob,
            was_new_link=was_new_link,
        )

    async def _run_ingest_time_analysis(
        self, blob: IngestedBlob, binary: Binary
    ) -> None:
        """Dispatch providers + auto-detect sources on first-upload.

        Errors are logged, not raised — a provider or detector blowing up
        must not fail the ingest response (blob is already persisted,
        sources + findings are a post-commit enrichment layer).

        Also fires the intake doctor (ticket 43) at the top so operators
        see prerequisite failures at ingest time instead of at first-scan
        time. Doctor + cleanup are both non-fatal — a failing check never
        refuses the ingest.
        """
        await self._run_intake_doctor_and_cleanup(binary)
        try:
            kind = ArtifactKind(binary.kind) if binary.kind else ArtifactKind.UNKNOWN
            # Compose the ingest-time fleet: cheap hardcoded providers +
            # operator-installed marketplace container packs + AI packs.
            # Mirrors api/app/api/v1/artifacts.py::rescan_binary so the
            # provider set the operator picked once (by installing packs
            # in /marketplace) is the same set that runs on first upload
            # and on every rescan. Loader errors are swallowed — a broken
            # marketplace row must not block a legitimate ingest.
            try:
                from shared.services.artifact_ingest.container_loader import (
                    load_container_providers,
                )

                _container_providers = await load_container_providers(self.session)
            except Exception:  # noqa: BLE001
                _container_providers = []
            try:
                from shared.services.artifact_ingest.ai_loader import (
                    load_ai_providers,
                )

                _ai_providers = await load_ai_providers(self.session)
            except Exception:  # noqa: BLE001
                _ai_providers = []
            providers = (
                tuple(_INGEST_TIME_PROVIDERS)
                + tuple(_container_providers)
                + tuple(_ai_providers)
            )
            result = analyze_blob(blob, kind, providers)
            logger.info(
                "artifact_analysis fired on ingest",
                extra={
                    "sha256": binary.sha256,
                    "kind": binary.kind,
                    "findings_count": len(result.findings),
                    "sources_detected": len(result.detected_sources),
                    "provider_errors": [
                        f"{r.capability_name}:{r.error}"
                        for r in result.runs
                        if r.error
                    ],
                },
            )

            # Persist auto-detected sources (chips populate immediately)
            # AND the ArtifactFindings (ticket 35). Both land under a
            # single session.commit() — one DB round trip for the whole
            # ingest-time enrichment pass.
            if result.detected_sources:
                sources_svc = BinarySourceService(self.session)
                await sources_svc.auto_detect_and_persist(
                    binary=binary, blob_path=blob.path
                )
            if result.findings:
                findings_svc = BinaryFindingService(self.session)
                await findings_svc.persist_from_analysis(binary, result)
            if result.detected_sources or result.findings:
                await self.session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ingest-time analysis failed",
                extra={"sha256": binary.sha256, "error": str(exc)},
                exc_info=True,
            )

    async def _run_intake_doctor_and_cleanup(self, binary: Binary) -> None:
        """Ticket 43 — fire doctor + cleanup at ingest time.

        Doctor runs synchronously under its own 10-second budget;
        cleanup is best-effort and runs synchronously too (fast — just
        rmtree on stale dirs, no DB round trip in v1).

        Results are logged with structured fields so an operator can
        trace them to the specific ingest via `sha256`. Both calls are
        wrapped in a blanket try/except — a doctor bug must NEVER
        refuse the ingest.
        """
        try:
            from shared.definitions.retention import MEDIA_ROOT
            from shared.services.intake import IntakeCleanup, IntakeDoctor

            kind = f"binary.{(binary.kind or 'unknown').lower()}"
            doctor = IntakeDoctor()
            # Ticket 44a: pass the session so checks can read the
            # marketplace state instead of running `which` probes.
            summary = await doctor.run(
                intake_kind=kind,
                context={"db_session": self.session},
            )
            logger.info(
                "intake doctor",
                extra={
                    "sha256": binary.sha256,
                    "kind": kind,
                    "doctor": summary.as_dict(),
                },
            )

            cleanup = IntakeCleanup(MEDIA_ROOT)
            cleanup_result = cleanup.sweep()
            if (
                cleanup_result.strix_workspaces_removed
                or cleanup_result.strix_clones_removed
                or cleanup_result.errors
            ):
                logger.info(
                    "intake cleanup",
                    extra={
                        "sha256": binary.sha256,
                        "cleanup": cleanup_result.as_dict(),
                    },
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "intake doctor/cleanup failed",
                extra={"sha256": binary.sha256, "error": str(exc)},
                exc_info=True,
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

    async def project_ids_for_binary(
        self, binary_id: uuid.UUID
    ) -> frozenset[uuid.UUID]:
        """Every project that has at least one target linked to this
        binary. Used by sha256-keyed routes to enforce the caller's
        project access: a reader must be a member of at least one of
        these projects to see the binary at all.

        An unlinked binary returns an empty set — no reader is
        authorized, which is correct: a binary with no target link
        belongs to no project.
        """
        result = await self.session.execute(
            select(Target.project_id)
            .join(BinaryTargetLink, BinaryTargetLink.target_id == Target.id)
            .where(BinaryTargetLink.binary_id == binary_id)
            .where(Target.project_id.is_not(None))
            .distinct()
        )
        return frozenset(result.scalars().all())
