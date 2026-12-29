"""POST /artifacts/ingest — three ingest modes:

1. multipart file upload: `file=@local.bin`
2. local-path (operator passes an absolute path reNgine can read)
3. URL (one-shot download with optional per-request headers)

All three return the same `ArtifactIngestResponse` shape. Idempotent: posting
the same bytes under the same target returns the existing Binary + Link.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.api.v1._authz_helpers import (
    assert_project_in_scope as _assert_project_in_scope,
    run_visible_to as _run_visible_to,
)
from app.core.database import get_session
from app.services.artifact import ArtifactService, IngestResult
from shared.models.target import Target as _Target
from shared.services.evidence_bundle.service import (
    UnauthorizedTarget as _UnauthorizedTarget,
    assert_target_access as _assert_target_access,
)
from shared.services.project_access import member_projects as _member_projects
from app.services.binary_finding import BinaryFindingRead, BinaryFindingService
from app.services.binary_finding_triage import (
    BinaryFindingTriageService,
    InvalidTriageState,
)
from app.services.binary_source_service import BinarySourceService
from shared.definitions.artifacts import ArtifactKind
from shared.definitions.retention import MEDIA_ROOT
from shared.models.binary_source import (
    BinarySourceConfidence,
    BinarySourceKind,
    BinarySourceProvider,
)
from shared.services.artifact_ingest.base import IngestFailure
from shared.services.package_registry import (
    PREVIEW_SCRATCH_ROOT,
    AllowlistViolation,
    InvalidPurl,
    KindMismatch,
    PreviewService,
    PypiIndexError,
    RegistryPreview,
    ScratchStore,
    SkopeoRequired,
    UnsupportedCoordType,
    allowlist_from_env,
)
from shared.services.package_registry.http_fetch import FetchFailed, http_fetch
from shared.services.package_registry.purl import parse_purl
from shared.services.package_registry.resolve import resolve_coord

# 47-05: map PURL coord-type to the BinarySource provider we tag the
# ingested blob with. Keep this in lockstep with BinarySourceProvider.
_COORD_PROVIDER = {
    "npm": BinarySourceProvider.NPMJS,
    "pypi": BinarySourceProvider.PYPI,
    "docker": BinarySourceProvider.DOCKERHUB,
}

router = APIRouter(prefix="/artifacts", tags=["artifacts"])


def get_preview_service() -> PreviewService:
    return PreviewService(
        store=ScratchStore(PREVIEW_SCRATCH_ROOT),
        fetcher=http_fetch,
        allowlist=allowlist_from_env(),
    )


def get_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ArtifactService:
    return ArtifactService(session, MEDIA_ROOT)


def get_source_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> BinarySourceService:
    return BinarySourceService(session)


def get_finding_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> BinaryFindingService:
    return BinaryFindingService(session)


def get_triage_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> BinaryFindingTriageService:
    return BinaryFindingTriageService(session)


class ArtifactIngestResponse(BaseModel):
    binary_id: uuid.UUID
    link_id: uuid.UUID
    sha256: str
    kind: ArtifactKind
    arch: str
    size_bytes: int
    was_new_blob: bool
    was_new_link: bool
    link_count: int = Field(
        description="How many targets this blob is linked to right now (dedup signal)."
    )
    # Populated only by ingest_upload_as_target so the frontend can
    # navigate to the newly-created Target detail page. None on the
    # plain /ingest/upload route (the target already existed).
    target_id: uuid.UUID | None = None
    target_value: str | None = None
    target_type: str | None = None


class LocalPathIngestRequest(BaseModel):
    target_id: uuid.UUID
    local_path: str = Field(min_length=1, max_length=4096)


class URLIngestRequest(BaseModel):
    target_id: uuid.UUID
    url: str = Field(min_length=1, max_length=4096)
    headers: dict[str, str] | None = None


async def _to_response(
    result: IngestResult,
    service: ArtifactService,
) -> ArtifactIngestResponse:
    link_count = len(await service.targets_for_binary(result.binary.id))
    return ArtifactIngestResponse(
        binary_id=result.binary.id,
        link_id=result.link.id,
        sha256=result.binary.sha256,
        kind=ArtifactKind(result.binary.kind),
        arch=result.binary.arch,
        size_bytes=result.binary.size_bytes,
        was_new_blob=result.was_new_blob,
        was_new_link=result.was_new_link,
        link_count=link_count,
    )


@router.post(
    "/ingest/upload",
    response_model=ArtifactIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_upload(
    _current_user: CurrentUser,
    service: Annotated[ArtifactService, Depends(get_service)],
    file: Annotated[UploadFile, File()],
    target_id: Annotated[uuid.UUID, Form()],
):
    """Stream a multipart upload into content-addressed storage."""
    try:
        result = await service.ingest_upload(
            file.file,
            target_id,
            file.filename or "upload",
        )
    except IngestFailure as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if exc.code.value == "binary.oversize"
            else status.HTTP_400_BAD_REQUEST,
            detail={"reason": exc.code.value, "detail": exc.detail},
        ) from exc
    return await _to_response(result, service)


@router.post(
    "/ingest/upload/as-target",
    response_model=ArtifactIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_upload_as_target(
    current_user: CurrentUser,
    service: Annotated[ArtifactService, Depends(get_service)],
    file: Annotated[UploadFile, File()],
    project_slug: Annotated[str, Form()],
):
    """Upload a binary/APK AND create a standalone Target row from it.

    Use when the operator wants the artifact to appear in the targets
    list as a peer of Domain/IP/URL targets, rather than attaching it
    to an existing target. The service maps ArtifactKind → TargetType
    (APK → APK, everything else → BINARY) and dedupes per project.
    """
    try:
        ingest, target = await service.ingest_upload_as_target(
            file.file,
            project_slug,
            current_user.id,
            file.filename or "upload",
        )
    except IngestFailure as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if exc.code.value == "binary.oversize"
            else status.HTTP_400_BAD_REQUEST,
            detail={"reason": exc.code.value, "detail": exc.detail},
        ) from exc
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    resp = await _to_response(ingest, service)
    resp.target_id = target.id
    resp.target_value = target.target_value
    resp.target_type = target.target_type.value
    return resp


@router.post(
    "/ingest/path",
    response_model=ArtifactIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_local_path(
    _current_user: CurrentUser,
    service: Annotated[ArtifactService, Depends(get_service)],
    body: LocalPathIngestRequest,
):
    """Ingest a binary already on reNgine's local filesystem."""
    try:
        result = await service.ingest_local_path(
            Path(body.local_path), body.target_id
        )
    except IngestFailure as exc:
        code = exc.code.value
        http_status = (
            status.HTTP_404_NOT_FOUND
            if code == "binary.path_not_found"
            else status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if code == "binary.oversize"
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(
            status_code=http_status,
            detail={"reason": code, "detail": exc.detail},
        ) from exc
    return await _to_response(result, service)


@router.post(
    "/ingest/url",
    response_model=ArtifactIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_url(
    _current_user: CurrentUser,
    service: Annotated[ArtifactService, Depends(get_service)],
    body: URLIngestRequest,
):
    """One-shot download via URL; headers (if given) are not persisted."""
    try:
        result = await service.ingest_url(
            body.url, body.target_id, body.headers
        )
    except IngestFailure as exc:
        code = exc.code.value
        http_status = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if code == "binary.oversize"
            else status.HTTP_502_BAD_GATEWAY
            if code == "binary.fetch_failed"
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(
            status_code=http_status,
            detail={"reason": code, "detail": exc.detail},
        ) from exc
    return await _to_response(result, service)


async def _require_binary_in_scope(
    *,
    session: AsyncSession,
    current_user,
    sha256: str,
    artifact_service: ArtifactService,
):
    """Resolve a sha256 to a Binary the caller is authorized to read.

    A binary is in scope when the caller is a member of ANY project
    that has a target linked to it. The 404 shape matches
    _require_target_in_scope so neither route is an existence
    oracle. Returns the Binary row to the caller.
    """
    binary = await artifact_service.by_sha256(sha256)
    access = await _member_projects(session, current_user)
    if binary is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "binary.not_found",
                "detail": (
                    "sha256 does not resolve to a binary this user "
                    "is authorized to read"
                ),
            },
        )
    if access is None:
        return binary  # superuser
    project_ids = await artifact_service.project_ids_for_binary(binary.id)
    if not (project_ids & access):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "binary.not_found",
                "detail": (
                    "sha256 does not resolve to a binary this user "
                    "is authorized to read"
                ),
            },
        )
    return binary


async def _require_target_in_scope(
    *,
    session: AsyncSession,
    current_user,
    target_id: uuid.UUID,
) -> _Target:
    """Resolve target_id or raise 404.

    Mirrors the evidence-ingest route's authz gate so a caller can
    not see binaries or binary findings for a target they are not a
    member of the project of. 404 (not 403) for both "wrong project"
    and "no such target" to avoid an existence oracle — same shape
    as ADR-0004 §4 and api/app/api/v1/evidence.py.
    """
    target = await session.get(_Target, target_id)
    access = await _member_projects(session, current_user)
    try:
        if target is None:
            raise _UnauthorizedTarget("target does not exist")
        _assert_target_access(
            target_project_id=target.project_id, access=access
        )
    except _UnauthorizedTarget:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "target.not_found",
                "detail": (
                    "target_id does not resolve to a target this "
                    "user is authorized to read artifacts for"
                ),
            },
        ) from None
    return target


@router.get(
    "/by-target/{target_id}",
    response_model=list[dict],
)
async def list_binaries_for_target(
    current_user: CurrentUser,
    service: Annotated[ArtifactService, Depends(get_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    target_id: uuid.UUID,
):
    """All binaries linked to this target.

    Gated by the caller's project membership — cross-project reads
    return 404 identical to a missing target.
    """
    await _require_target_in_scope(
        session=session, current_user=current_user, target_id=target_id
    )
    rows = await service.binaries_for_target(target_id)
    return [
        {
            "id": str(b.id),
            "sha256": b.sha256,
            "kind": b.kind,
            "arch": b.arch,
            "original_filename": b.original_filename,
            "size_bytes": b.size_bytes,
            "first_seen": b.first_seen.isoformat(),
            "last_seen": b.last_seen.isoformat(),
        }
        for b in rows
    ]


# ---------- ticket 33: binary source + release links ----------


class BinarySourceAttachRequest(BaseModel):
    kind: BinarySourceKind
    provider: BinarySourceProvider
    url: str = Field(min_length=1, max_length=2048)


class BinarySourceOut(BaseModel):
    kind: str
    provider: str
    url: str
    confidence: str
    added_by: str | None
    added_at: str


class BinarySourceChipOut(BaseModel):
    kind: str
    present: bool
    url: str | None
    provider: str | None
    confidence: str | None


async def _get_binary_by_sha(
    service: ArtifactService, sha256: str
) -> uuid.UUID | None:
    """Resolve a sha256 to binary_id without exposing the Binary row shape."""
    from shared.models.binary import Binary as _Binary  # noqa: PLC0415

    row = (
        await service.session.execute(
            __import__("sqlalchemy", fromlist=["select"])
            .select(_Binary)
            .where(_Binary.sha256 == sha256)
        )
    ).scalar_one_or_none()
    return row.id if row else None


@router.post(
    "/binary/{sha256}/sources",
    response_model=BinarySourceOut,
    status_code=status.HTTP_201_CREATED,
)
async def attach_binary_source(
    current_user: CurrentUser,
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    source_service: Annotated[BinarySourceService, Depends(get_source_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
    body: BinarySourceAttachRequest,
):
    """Operator attaches a source/release link to a Binary.

    Rows added via this route are marked `operator_verified` so they
    win over auto-detected rows of the same kind in the UI-chip view.
    Gated by the caller's membership of at least one project with a
    target linked to this binary.
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    binary_id = binary.id
    row = await source_service.attach(
        binary_id=binary_id,
        kind=body.kind,
        provider=body.provider,
        url=body.url,
        confidence=BinarySourceConfidence.OPERATOR_VERIFIED,
        added_by=current_user.email if hasattr(current_user, "email") else None,
    )
    await source_service.session.commit()
    return BinarySourceOut(
        kind=row.kind,
        provider=row.provider,
        url=row.url,
        confidence=row.confidence,
        added_by=row.added_by,
        added_at=row.added_at.isoformat(),
    )


@router.get(
    "/binary/{sha256}/sources",
    response_model=list[BinarySourceChipOut],
)
async def list_binary_source_chips(
    current_user: CurrentUser,
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    source_service: Annotated[BinarySourceService, Depends(get_source_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
):
    """UI chip view: one chip per `UI_CHIP_KINDS`, each absent-aware.

    Absent kinds return `present=False` + `url=None` so the UI knows
    to render a greyed-out chip titled "no source URL recorded".
    Gated by project membership (see `_require_binary_in_scope`).
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    chips = await source_service.ui_chips(binary.id)
    return [
        BinarySourceChipOut(
            kind=c.kind,
            present=c.present,
            url=c.url,
            provider=c.provider,
            confidence=c.confidence,
        )
        for c in chips
    ]


# ---------- ticket 35: binary findings (artifact-scoped) ----------


class BinaryFindingOut(BaseModel):
    id: uuid.UUID
    binary_id: uuid.UUID
    sha256: str
    capability_name: str
    template_id: str
    severity: str
    matched_at: str
    fingerprint: str
    cwe_ids: list[str]
    cve_ids: list[str]
    description: str | None
    evidence: dict
    first_seen: str
    last_seen: str
    # Ticket 38 — nested triage, null when the operator hasn't decided
    triage_state: str | None = None
    triage_notes: str | None = None
    triage_updated_at: str | None = None


def _finding_out(r: BinaryFindingRead) -> BinaryFindingOut:
    return BinaryFindingOut(
        id=r.id,
        binary_id=r.binary_id,
        sha256=r.sha256,
        capability_name=r.capability_name,
        template_id=r.template_id,
        severity=r.severity,
        matched_at=r.matched_at,
        fingerprint=r.fingerprint,
        cwe_ids=r.cwe_ids,
        cve_ids=r.cve_ids,
        description=r.description,
        evidence=r.evidence,
        first_seen=r.first_seen.isoformat(),
        last_seen=r.last_seen.isoformat(),
        triage_state=r.triage_state,
        triage_notes=r.triage_notes,
        triage_updated_at=(
            r.triage_updated_at.isoformat() if r.triage_updated_at else None
        ),
    )


class TriageIn(BaseModel):
    state: str = Field(..., description="open|confirmed|false_positive|accepted")
    notes: str | None = Field(default=None, max_length=4000)


class TriageOut(BaseModel):
    binary_id: uuid.UUID
    fingerprint: str
    state: str
    notes: str | None
    decided_at: str
    updated_at: str


class RescanIn(BaseModel):
    """Optional narrowing for POST /binary/{sha}/rescan.

    `providers` filters by provider.capability_name — a caller can run
    just one lane (e.g. only `zword.strings_hygiene`) or several. Empty
    / unset runs every provider that `supports(kind)`.
    """

    providers: list[str] | None = None


class RescanRunOut(BaseModel):
    capability_name: str
    findings_added: int
    skipped: bool = False
    error: str | None = None


class RescanOut(BaseModel):
    sha256: str
    kind: str
    runs: list[RescanRunOut]
    detected_sources_added: int


class CapabilityOut(BaseModel):
    """One scanner lane — what it is, whether it applies to THIS binary,
    whether the backing CLI is installed on the worker, and what it has
    emitted for this binary so far."""

    capability_name: str
    supports_kind: bool
    tool_present: bool | None  # None = not a subprocess-backed provider
    tool_name: str | None  # e.g. "rea", "zword" — null for pure-Python
    findings_recorded: int


class BinaryCapabilitiesOut(BaseModel):
    sha256: str
    kind: str
    capabilities: list[CapabilityOut]


def _provider_cli_hint(capability_name: str) -> str | None:
    """Which CLI name the doctor would probe for this capability.
    Pure-Python providers return None — they're always "present"."""
    if capability_name.startswith("rea."):
        return "rea"
    if capability_name.startswith("zword."):
        return "zword"
    return None


@router.get(
    "/binary/{sha256}/capabilities",
    response_model=BinaryCapabilitiesOut,
)
async def list_binary_capabilities(
    current_user: CurrentUser,
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
):
    """Enumerate the scanner fleet for one binary.

    For each provider in `ARTIFACT_PROVIDERS`, reports whether it
    supports this binary's kind, whether its backing CLI is installed on
    the worker (via `shutil.which` on the main app host; for distributed
    workers the Doctor card is authoritative), and how many findings it
    has recorded against this binary so far.

    Powers the detail page's "Analyze" dropdown and the doctor delta
    ("zword installed → 5 lanes active" vs "zword missing → 4 lanes +
    1 greyed").
    """
    import shutil

    from stages.artifact_analysis.providers import ARTIFACT_PROVIDERS

    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    kind = ArtifactKind(binary.kind) if binary.kind else ArtifactKind.UNKNOWN

    findings = await finding_service.for_binary(sha256)
    per_cap: dict[str, int] = {}
    for f in findings:
        per_cap[f.capability_name] = per_cap.get(f.capability_name, 0) + 1

    caps: list[CapabilityOut] = []
    for provider in ARTIFACT_PROVIDERS:
        cli = _provider_cli_hint(provider.capability_name)
        caps.append(
            CapabilityOut(
                capability_name=provider.capability_name,
                supports_kind=provider.supports(kind),
                tool_present=(shutil.which(cli) is not None) if cli else None,
                tool_name=cli,
                findings_recorded=per_cap.get(provider.capability_name, 0),
            )
        )
    return BinaryCapabilitiesOut(
        sha256=binary.sha256, kind=kind.value, capabilities=caps
    )


@router.post(
    "/binary/{sha256}/rescan",
    response_model=RescanOut,
    status_code=status.HTTP_200_OK,
)
async def rescan_binary(
    current_user: CurrentUser,
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
    body: RescanIn | None = None,
):
    """Re-run the full (or filtered) artifact-analysis stage against a
    stored blob.

    Ingest-time ran a minimal baseline (ELF mitigation + strings + APK
    manifest) because the subprocess-backed providers (rea, zword) are
    scan-scoped by design. This route executes `ARTIFACT_PROVIDERS` — the
    full stock tuple, optionally narrowed by `body.providers` — against
    the stored blob and upserts via the same `persist_from_analysis`
    path ingest uses, so re-runs are idempotent on the
    (binary_id, fingerprint) constraint.

    Gated the same way as the other sha256-keyed routes: 404 outside
    project scope.
    """
    from pathlib import Path

    from shared.services.artifact_ingest.base import IngestedBlob as _Blob
    from shared.services.artifact_ingest.ingest import blob_path as _blob_path
    from stages.artifact_analysis.providers import ARTIFACT_PROVIDERS
    from stages.artifact_analysis.stage import analyze_blob as _analyze

    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    on_disk: Path = _blob_path(artifact_service.media_root, binary.sha256)
    if not on_disk.exists():
        raise HTTPException(
            status_code=410,
            detail={
                "reason": "blob.missing",
                "detail": "stored blob not found on disk",
            },
        )
    kind = ArtifactKind(binary.kind) if binary.kind else ArtifactKind.UNKNOWN
    blob = _Blob(
        path=on_disk,
        sha256=binary.sha256,
        origin=f"rescan:{binary.sha256}",
        size=binary.size_bytes or 0,
        declared_hint=binary.kind or "",
    )

    # Compose static (hardcoded + template) providers with any
    # installed DOCKER_IMAGE marketplace packs the loader resolves
    # from DB. Container pack construction failures are logged and
    # skipped; the rescan proceeds with whatever loaded cleanly.
    try:
        from shared.services.artifact_ingest.container_loader import (
            load_container_providers,
        )

        _container_providers = await load_container_providers(session)
    except Exception:  # noqa: BLE001
        _container_providers = []
    try:
        from shared.services.artifact_ingest.ai_loader import (
            load_ai_providers,
        )

        _ai_providers = await load_ai_providers(session)
    except Exception:  # noqa: BLE001
        _ai_providers = []
    providers = (
        tuple(ARTIFACT_PROVIDERS)
        + tuple(_container_providers)
        + tuple(_ai_providers)
    )
    if body and body.providers:
        wanted = set(body.providers)
        unknown = wanted - {p.capability_name for p in providers}
        if unknown:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "providers.unknown",
                    "detail": f"no such provider(s): {sorted(unknown)}",
                },
            )
        providers = tuple(p for p in providers if p.capability_name in wanted)
    # analyze_blob is sync and each provider.run() may block on a
    # subprocess (zword, rea, docker). Running it inline on the async
    # event loop would freeze the whole API for the scan duration.
    from fastapi.concurrency import run_in_threadpool

    result = await run_in_threadpool(_analyze, blob, kind, providers)

    # Chain resolver — second-pass taxonomy bridge. Reads the
    # awesome-binary-bugbounty catalog, infers chain coverage from the
    # just-produced finding set, appends INFO chain leads as additional
    # ArtifactFinding rows on the result. Honest: chain leads never
    # upgrade a constituent finding's severity. They surface the chain's
    # impact_questions so operator triage has a gate before promoting.
    from stages.artifact_analysis.chain_resolver import ChainResolver as _ChainResolver

    try:
        resolver = _ChainResolver()
        if resolver.catalog_loaded:
            current_findings = list(getattr(result, "findings", None) or [])
            for lead in resolver.resolve(current_findings):
                current_findings.append(
                    resolver.to_artifact_finding(sha256, lead)
                )
            # The stage result is a dataclass; mutate in place where it
            # accepts it, else rebuild via __class__ with a `findings`
            # override. Both shapes exist in the test matrix.
            if hasattr(result, "findings"):
                try:
                    result.findings = current_findings  # type: ignore[attr-defined]
                except (AttributeError, TypeError):
                    pass
    except Exception:
        # resolver is best-effort; never fail rescan on a missing catalog
        pass

    # Coverage reporter — honesty layer. Reads the same catalog as
    # ChainResolver and emits one INFO finding per scan listing which
    # taxonomy families this scan did NOT touch, plus which families
    # have no provider wired at all. Operators see the gap per-ingest
    # instead of having to grep the catalog manually.
    try:
        from stages.artifact_analysis.coverage_reporter import (
            CoverageReporter as _CoverageReporter,
        )

        reporter = _CoverageReporter()
        if reporter.catalog_loaded:
            current_findings = list(getattr(result, "findings", None) or [])
            coverage_finding = reporter.report(current_findings, sha256)
            if coverage_finding is not None:
                current_findings.append(coverage_finding)
                if hasattr(result, "findings"):
                    try:
                        result.findings = current_findings  # type: ignore[attr-defined]
                    except (AttributeError, TypeError):
                        pass
    except Exception:
        # reporter is best-effort; never fail rescan on a missing catalog
        pass
    before = len(await finding_service.for_binary(sha256))
    await finding_service.persist_from_analysis(binary, result)

    # Space logs — one row per ProviderRun. Best-effort: a write
    # failure here MUST NOT lose the findings persist above. The
    # commit batches both: if the marketplace write errors, the
    # findings still land.
    try:
        from app.services.marketplace import MarketplaceService
        from shared.utils.datetime import utc_now

        _mkt = MarketplaceService(session)
        # Map capability_name -> container provider instance so we can
        # pull peak metrics off each one (hardcoded providers don't
        # have these attrs — getattr defaults keep this safe).
        _providers_by_cap = {
            getattr(p, "capability_name", ""): p for p in providers
        }
        for r in result.runs:
            prov = _providers_by_cap.get(r.capability_name)
            cpu_peak = float(getattr(prov, "last_peaks_cpu_pct", 0.0) or 0.0)
            rss_peak = int(getattr(prov, "last_peaks_rss_bytes", 0) or 0)
            ctr_name = getattr(prov, "last_container_name", None)
            await _mkt.record_run(
                capability_name=r.capability_name,
                binary_sha256=binary.sha256,
                started_at=utc_now(),
                duration_ms=getattr(r, "duration_ms", 0) or 0,
                findings_count=len(r.findings),
                error=r.error or None,
                log_tail=(
                    getattr(r, "skipped_reason", "") or None
                ),
                cpu_pct_peak=cpu_peak,
                rss_bytes_peak=rss_peak,
                container_name=ctr_name,
            )
    except Exception:
        # space-logs are observational; never fail the rescan over them
        pass

    await session.commit()
    after = len(await finding_service.for_binary(sha256))
    delta_total = max(after - before, 0)

    runs: list[RescanRunOut] = []
    total_finding_hits = sum(len(r.findings) for r in result.runs) or 1
    for r in result.runs:
        # Proportionally attribute the net-new finding count to the
        # providers that contributed hits this run. A provider whose run
        # returned zero still reports zero — but we never fabricate a
        # positive attribution to one that didn't find anything.
        hits = len(r.findings)
        attributed = (
            round(delta_total * hits / total_finding_hits) if total_finding_hits else 0
        )
        runs.append(
            RescanRunOut(
                capability_name=r.capability_name,
                findings_added=attributed,
                skipped=False,
                error=r.error,
            )
        )
    return RescanOut(
        sha256=binary.sha256,
        kind=kind.value,
        runs=runs,
        detected_sources_added=len(result.detected_sources),
    )


@router.get("/binary/{sha256}/findings", response_model=list[BinaryFindingOut])
async def list_binary_findings(
    current_user: CurrentUser,
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
):
    """Ingest-time findings for one Binary (identified by sha256).

    Gated by project membership — a caller must be a member of at
    least one project with a target linked to this binary.
    """
    await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    return [_finding_out(r) for r in await finding_service.for_binary(sha256)]


@router.get(
    "/by-target/{target_id}/findings", response_model=list[BinaryFindingOut]
)
async def list_binary_findings_for_target(
    current_user: CurrentUser,
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    target_id: uuid.UUID,
):
    """Every binary finding for every binary linked to this target.

    Gated by the caller's project membership — cross-project reads
    return 404 identical to a missing target.
    """
    await _require_target_in_scope(
        session=session, current_user=current_user, target_id=target_id
    )
    return [_finding_out(r) for r in await finding_service.for_target(target_id)]


# ---------- ticket 38: binary finding triage ----------


@router.post(
    "/binary/{sha256}/findings/{fingerprint}/triage",
    response_model=TriageOut,
)
async def set_binary_finding_triage(
    current_user: CurrentUser,
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    triage_service: Annotated[
        BinaryFindingTriageService, Depends(get_triage_service)
    ],
    artifact_service: Annotated[ArtifactService, Depends(get_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    sha256: str,
    fingerprint: str,
    body: TriageIn,
):
    """Set/replace the triage state for one finding on this binary.

    Keyed on (binary_id, fingerprint) — the decision follows the blob,
    not any particular target link. Reuses the Vulnerability state
    vocabulary (open | confirmed | false_positive | accepted). Gated
    by project membership on any linked target.
    """
    await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    # Resolve sha256 → binary_id by looking up any finding on that binary.
    reads = await finding_service.for_binary(sha256)
    if not reads:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="no binary with that sha256 (or no findings on it)",
        )
    binary_id = reads[0].binary_id
    # Guard: the fingerprint must correspond to an actual finding on
    # this binary — otherwise we'd persist orphan triage rows.
    if not any(r.fingerprint == fingerprint for r in reads):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="no finding with that fingerprint on this binary",
        )
    try:
        tr = await triage_service.set_triage(
            binary_id=binary_id,
            fingerprint=fingerprint,
            state=body.state,
            notes=body.notes,
            decided_by=current_user.id,
        )
    except InvalidTriageState as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)
        )
    return TriageOut(
        binary_id=binary_id,
        fingerprint=fingerprint,
        state=tr.state,
        notes=tr.notes,
        decided_at=tr.decided_at.isoformat(),
        updated_at=tr.updated_at.isoformat(),
    )


# ---------- ticket 39: metrics panel ----------


class BinaryFindingMetrics(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_triage_state: dict[str, int]
    untriaged: int
    oldest_first_seen: str | None


@router.get("/metrics/binary-findings", response_model=BinaryFindingMetrics)
async def binary_finding_metrics(
    current_user: CurrentUser,
    finding_service: Annotated[
        BinaryFindingService, Depends(get_finding_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    project_id: uuid.UUID | None = None,
):
    # When project_id is set the caller must be a member, same gate
    # as the Strix queue body: cross-project returns 404 same shape
    # as a missing project (no existence oracle).
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=project_id, access=access)
    """Operator-facing counts before we commit to a retention policy.

    Measurement first (ticket 39): decide reaper window + whether we
    need partitioning only when real numbers say so. Project-scoped
    when `project_id` is passed.
    """
    return BinaryFindingMetrics(**(await finding_service.metrics(project_id)))


# ---------- ticket 40b: strix web scans ----------

from app.services.strix_run import StrixRunService  # noqa: E402
from shared.services.celery_dispatch import dispatch_noir_run, dispatch_strix_run  # noqa: E402


def get_strix_run_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> StrixRunService:
    return StrixRunService(session)


class StrixScanIn(BaseModel):
    target: str = Field(..., max_length=2000, description="URL, repo, or path")
    ai_connection_id: uuid.UUID | None = None
    project_id: uuid.UUID | None = None
    max_budget_usd: float = Field(default=2.0, ge=0.1, le=100.0)
    max_turns: int = Field(default=50, ge=1, le=500)
    instruction: str | None = Field(default=None, max_length=4000)


class StrixScanOut(BaseModel):
    id: uuid.UUID
    target: str
    state: str
    ai_connection_id: uuid.UUID | None
    project_id: uuid.UUID | None
    max_budget_usd: float
    max_turns: int
    instruction: str | None
    result_json: dict
    stderr_tail: str | None
    exit_code: int | None
    created_at: str
    started_at: str | None
    finished_at: str | None


def _run_out(r) -> StrixScanOut:
    return StrixScanOut(
        id=r.id,
        target=r.target,
        state=r.state,
        ai_connection_id=r.ai_connection_id,
        project_id=r.project_id,
        # DB column is Numeric(12, 6) — StrixScanOut.max_budget_usd
        # is a Pydantic float. Pydantic v2 coerces Decimal → float
        # cleanly; explicit float() makes the contract legible.
        max_budget_usd=float(r.max_budget_usd),
        max_turns=r.max_turns,
        instruction=r.instruction,
        result_json=r.result_json or {},
        stderr_tail=r.stderr_tail,
        exit_code=r.exit_code,
        created_at=r.created_at.isoformat(),
        started_at=r.started_at.isoformat() if r.started_at else None,
        finished_at=r.finished_at.isoformat() if r.finished_at else None,
    )


@router.post("/strix/scans", response_model=StrixScanOut, status_code=status.HTTP_202_ACCEPTED)
async def queue_strix_scan(
    current_user: CurrentUser,
    strix_service: Annotated[
        StrixRunService, Depends(get_strix_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    body: StrixScanIn,
):
    """Queue a Strix invocation against a target.

    Uses the fork's existing AiConnection (either the one named by
    `ai_connection_id` or the newest) — one connection, one key, one
    ledger. The invocation runs in the Celery worker; poll
    `GET /strix/scans/{id}` for state transitions (queued → running
    → succeeded|failed|budget_exhausted).

    When `project_id` is set, the caller must be a member of that
    project; mismatches return 404 identical to a missing project
    so the endpoint is not an existence oracle.
    """
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=body.project_id, access=access)
    run = await strix_service.queue(
        target=body.target,
        ai_connection_id=body.ai_connection_id,
        project_id=body.project_id,
        max_budget_usd=body.max_budget_usd,
        max_turns=body.max_turns,
        instruction=body.instruction,
    )
    dispatch_strix_run(str(run.id))
    return _run_out(run)


@router.get("/strix/scans/{run_id}", response_model=StrixScanOut)
async def get_strix_scan(
    current_user: CurrentUser,
    strix_service: Annotated[
        StrixRunService, Depends(get_strix_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    run_id: uuid.UUID,
):
    run = await strix_service.get(run_id)
    access = await _member_projects(session, current_user)
    if run is None or not _run_visible_to(
        run_project_id=run.project_id, access=access
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="strix run not found"
        )
    return _run_out(run)


@router.get("/strix/scans", response_model=list[StrixScanOut])
async def list_strix_scans(
    current_user: CurrentUser,
    strix_service: Annotated[
        StrixRunService, Depends(get_strix_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: int = 25,
):
    access = await _member_projects(session, current_user)
    runs = await strix_service.list_recent(limit=limit)
    visible = [
        r
        for r in runs
        if _run_visible_to(run_project_id=r.project_id, access=access)
    ]
    return [_run_out(r) for r in visible]


# ---------- ticket 41: strix source-mode scans ----------

from app.services.strix_source import StrixSourceService, SourceNotAvailable  # noqa: E402


def get_strix_source_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> StrixSourceService:
    return StrixSourceService(session)


class StrixSourceScanIn(BaseModel):
    source_index: int = Field(default=0, ge=0)
    ai_connection_id: uuid.UUID | None = None
    project_id: uuid.UUID | None = None
    max_budget_usd: float = Field(default=3.0, ge=0.1, le=100.0)
    max_turns: int = Field(default=80, ge=1, le=500)
    instruction: str | None = Field(default=None, max_length=4000)


class StrixSourceScanOut(BaseModel):
    run: StrixScanOut
    source_url: str
    local_path: str
    cloned: bool


@router.post(
    "/binary/{sha256}/strix-source-scan",
    response_model=StrixSourceScanOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def queue_strix_source_scan(
    current_user: CurrentUser,
    sha256: str,
    body: StrixSourceScanIn,
    artifact_service: Annotated[
        ArtifactService, Depends(get_artifact_service)
    ],
    source_service: Annotated[
        StrixSourceService, Depends(get_strix_source_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """Queue a Strix source-audit run on a binary's source_repo chip.

    Resolves the Nth source_repo chip (by source_index), shallow-clones
    it if remote (idempotent — reuses existing clones), and queues the
    Strix invocation. The Celery worker invokes Strix against the local
    path. Strix picks source-mode automatically for a filesystem target.

    When `project_id` is set, the caller must be a member of it —
    same gate as the URL-mode queue route. The binary itself is
    also gated by membership on any of its linked targets.
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=body.project_id, access=access)
    try:
        run, resolved = await source_service.queue_scan(
            binary.id,
            source_index=body.source_index,
            ai_connection_id=body.ai_connection_id,
            project_id=body.project_id,
            max_budget_usd=body.max_budget_usd,
            max_turns=body.max_turns,
            instruction=body.instruction,
        )
    except SourceNotAvailable as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )

    dispatch_strix_run(str(run.id))
    return StrixSourceScanOut(
        run=_run_out(run),
        source_url=resolved.source_url,
        local_path=str(resolved.local_path),
        cloned=resolved.cloned,
    )


# ---------- T-100: noir source-audit scans ----------

from app.services.noir_source import (  # noqa: E402
    NoirSourceService,
    SourceNotAvailable as NoirSourceNotAvailable,
)
from shared.models.strix_run import StrixRun as _StrixRunRow  # noqa: E402
from sqlmodel import select as _select  # noqa: E402


def get_noir_source_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> NoirSourceService:
    return NoirSourceService(session)


class NoirSourceScanIn(BaseModel):
    source_index: int = Field(default=0, ge=0)
    project_id: uuid.UUID | None = None
    passive_scan: bool = True
    probe_url: str | None = Field(default=None, max_length=2000)


class NoirSourceScanOut(BaseModel):
    run: StrixScanOut
    source_url: str
    local_path: str
    cloned: bool


@router.post(
    "/binary/{sha256}/noir-source-scan",
    response_model=NoirSourceScanOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def queue_noir_source_scan(
    current_user: CurrentUser,
    sha256: str,
    body: NoirSourceScanIn,
    artifact_service: Annotated[
        ArtifactService, Depends(get_artifact_service)
    ],
    source_service: Annotated[
        NoirSourceService, Depends(get_noir_source_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """Queue a noir source-audit run on a binary's source_repo chip.

    Mirrors the Strix source-scan route. Deterministic (no LLM), so no
    budget / connection. Findings (endpoints + passive-scan alerts)
    land as BinaryFinding rows via the noir bridge.
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=body.project_id, access=access)
    try:
        run, resolved = await source_service.queue_scan(
            binary.id,
            source_index=body.source_index,
            project_id=body.project_id,
            probe_url=body.probe_url,
            passive_scan=body.passive_scan,
        )
    except NoirSourceNotAvailable as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )
    dispatch_noir_run(str(run.id))
    return NoirSourceScanOut(
        run=_run_out(run),
        source_url=resolved.source_url,
        local_path=str(resolved.local_path),
        cloned=resolved.cloned,
    )


@router.get("/noir/scans", response_model=list[StrixScanOut])
async def list_noir_scans(
    current_user: CurrentUser,
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: int = 25,
):
    """Recent noir runs the caller can see (project-scoped)."""
    access = await _member_projects(session, current_user)
    rows = (
        await session.execute(
            _select(_StrixRunRow)
            .where(_StrixRunRow.provider == "noir")
            .order_by(_StrixRunRow.created_at.desc())
            .limit(max(1, min(limit, 100)))
        )
    ).scalars().all()
    visible = [
        r
        for r in rows
        if _run_visible_to(run_project_id=r.project_id, access=access)
    ]
    return [_run_out(r) for r in visible]


@router.get("/noir/scans/{run_id}", response_model=StrixScanOut)
async def get_noir_scan(
    current_user: CurrentUser,
    run_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
):
    row = await session.get(_StrixRunRow, run_id)
    if row is None or row.provider != "noir":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="noir run not found"
        )
    access = await _member_projects(session, current_user)
    if not _run_visible_to(run_project_id=row.project_id, access=access):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="noir run not found"
        )
    return _run_out(row)


# ---------- T-A: unified source-audit provider picker ----------

from app.services.source_audit_registry import (  # noqa: E402
    build_source_audit_providers,
)


@router.get("/source-audit/providers")
async def list_source_audit_providers(
    _current_user: CurrentUser,
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """T-A — every installed source-audit backend.

    Hardcoded: noir (deterministic static), strix (AI agent). Dynamic:
    vulnhuntr, fabric (marketplace AI_PROVIDER packs with the matching
    runner_type). Each entry carries a per-provider settings schema
    the UI uses to render the dispatch dialog.
    """
    providers = await build_source_audit_providers(session)
    return {"providers": [p.to_dict() for p in providers]}


class SourceAuditDispatchIn(BaseModel):
    provider: str = Field(
        ..., description="Slug from /source-audit/providers (noir, strix, or a pack slug)"
    )
    settings: dict = Field(
        default_factory=dict,
        description="Provider-specific settings matching the schema from /source-audit/providers",
    )
    project_id: uuid.UUID | None = None


@router.post(
    "/binary/{sha256}/source-audit",
    status_code=status.HTTP_202_ACCEPTED,
)
async def dispatch_source_audit(
    current_user: CurrentUser,
    sha256: str,
    body: SourceAuditDispatchIn,
    artifact_service: Annotated[
        ArtifactService, Depends(get_artifact_service)
    ],
    noir_service: Annotated[
        NoirSourceService, Depends(get_noir_source_service)
    ],
    source_service: Annotated[
        StrixSourceService, Depends(get_strix_source_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """T-A — unified dispatch to any installed source-audit backend.

    Routes by provider slug:
      - "noir"  → NoirSourceService.queue_scan
      - "strix" → StrixSourceService.queue_scan
      - "<pack-slug>" (vulnhuntr/fabric) → NOT YET WIRED — returns 501.
         The clone→tar→ingest path lands in a follow-up ticket; for now
         the UI can still render these providers (so operators see what
         is installed) but dispatching them is deferred to the normal
         artifact upload path.
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=body.project_id, access=access)

    settings = body.settings or {}
    source_index = int(settings.get("source_index", 0))

    if body.provider == "noir":
        try:
            run, resolved = await noir_service.queue_scan(
                binary.id,
                source_index=source_index,
                project_id=body.project_id,
                probe_url=settings.get("probe_url"),
                passive_scan=bool(settings.get("passive_scan", True)),
            )
        except NoirSourceNotAvailable as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            )
        dispatch_noir_run(str(run.id))
        return {
            "provider": "noir",
            "run": _run_out(run),
            "source_url": resolved.source_url,
            "local_path": str(resolved.local_path),
            "cloned": resolved.cloned,
        }

    if body.provider == "strix":
        ai_connection_id = settings.get("ai_connection_id")
        try:
            run, resolved = await source_service.queue_scan(
                binary.id,
                source_index=source_index,
                ai_connection_id=uuid.UUID(ai_connection_id)
                if ai_connection_id
                else None,
                project_id=body.project_id,
                max_budget_usd=float(settings.get("max_budget_usd", 3.0)),
                max_turns=int(settings.get("max_turns", 80)),
                instruction=settings.get("instruction"),
            )
        except SourceNotAvailable as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            )
        dispatch_strix_run(str(run.id))
        return {
            "provider": "strix",
            "run": _run_out(run),
            "source_url": resolved.source_url,
            "local_path": str(resolved.local_path),
            "cloned": resolved.cloned,
        }

    # Marketplace-backed providers (vulnhuntr, fabric) — the pack is
    # installed, but the clone→tar→ingest bridge is a separate ticket.
    # The provider is surfaced in the picker; dispatch is not yet wired.
    providers = await build_source_audit_providers(session)
    known = [p for p in providers if p.slug == body.provider]
    if not known:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown source-audit provider: {body.provider}",
        )
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=(
            f"Dispatch for {known[0].source} (pack {body.provider!r}) is "
            "not yet wired. For now, run via the normal artifact upload "
            "flow with scanner_toggles pinning only this pack."
        ),
    )


# ---------- ticket 42: android runtime scans ----------

from app.services.android_run import AndroidRunService  # noqa: E402
from shared.services.android_runtime.capabilities import (  # noqa: E402
    probe as probe_android_capabilities,
)
from shared.services.celery_dispatch import dispatch_android_run  # noqa: E402


def get_android_run_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> AndroidRunService:
    return AndroidRunService(session)


class AndroidScanIn(BaseModel):
    runtime: str = Field(default="redroid", max_length=20)
    frida_scripts: list[str] = Field(default_factory=list)
    test_plan: str | None = Field(default=None, max_length=8000)
    project_id: uuid.UUID | None = None


class AndroidScanOut(BaseModel):
    id: uuid.UUID
    binary_id: uuid.UUID
    state: str
    runtime: str
    project_id: uuid.UUID | None
    frida_scripts: list[str]
    test_plan: str | None
    result_json: dict
    stderr_tail: str | None
    exit_code: int | None
    created_at: str
    started_at: str | None
    finished_at: str | None


def _android_out(r) -> AndroidScanOut:
    return AndroidScanOut(
        id=r.id,
        binary_id=r.binary_id,
        state=r.state,
        runtime=r.runtime,
        project_id=r.project_id,
        frida_scripts=list(r.frida_scripts or []),
        test_plan=r.test_plan,
        result_json=r.result_json or {},
        stderr_tail=r.stderr_tail,
        exit_code=r.exit_code,
        created_at=r.created_at.isoformat(),
        started_at=r.started_at.isoformat() if r.started_at else None,
        finished_at=r.finished_at.isoformat() if r.finished_at else None,
    )


@router.post(
    "/binary/{sha256}/android-scan",
    response_model=AndroidScanOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def queue_android_scan(
    current_user: CurrentUser,
    sha256: str,
    body: AndroidScanIn,
    artifact_service: Annotated[ArtifactService, Depends(get_artifact_service)],
    android_service: Annotated[
        AndroidRunService, Depends(get_android_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """Queue an Android dynamic-analysis run against an APK.

    Runtime slots: 'redroid' (real container + Frida scripts; the
    only one implemented today). A worker without the runtime
    installed raises NotImplementedError at adapter build time — the
    service never fabricates results.

    Gated by project membership on any linked target; an explicit
    body.project_id must also pass the membership check.
    """
    binary = await _require_binary_in_scope(
        session=session,
        current_user=current_user,
        sha256=sha256,
        artifact_service=artifact_service,
    )
    access = await _member_projects(session, current_user)
    _assert_project_in_scope(project_id=body.project_id, access=access)
    if (binary.kind or "").lower() != "apk":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"binary kind is {binary.kind!r}, android-scan requires 'apk'",
        )

    try:
        run = await android_service.queue(
            binary_id=binary.id,
            runtime=body.runtime,
            frida_scripts=body.frida_scripts,
            test_plan=body.test_plan,
            project_id=body.project_id,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )

    dispatch_android_run(str(run.id))
    return _android_out(run)


@router.get(
    "/android/capabilities",
)
async def android_capabilities(_current_user: CurrentUser):
    """What this worker can actually do for Android runs.

    Returns a list of {name, status, reason} rows. The UI uses this
    to grey out unsupported modes BEFORE an operator kicks off a run
    that would fail mid-way. Cheap to call — probes are env + file
    checks only; nothing starts redroid or touches the network.

    Current cap names: host.binder, docker.cli, frida.client,
    frida.server.binary, frida.server.download, logcat.capture,
    mode.batch, mode.live. New caps may be added without changing
    the response shape.
    """
    return probe_android_capabilities().as_dict()


@router.get(
    "/android/scans/{run_id}",
    response_model=AndroidScanOut,
)
async def get_android_scan(
    current_user: CurrentUser,
    run_id: uuid.UUID,
    android_service: Annotated[
        AndroidRunService, Depends(get_android_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
):
    """Fetch one android run; gated by project membership — same shape
    as the Strix get route. Returns 404 when the run belongs to a
    project the caller is not a member of."""
    run = await android_service.get(run_id)
    access = await _member_projects(session, current_user)
    if run is None or not _run_visible_to(
        run_project_id=run.project_id, access=access
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="android run not found"
        )
    return _android_out(run)


@router.get(
    "/android/scans",
    response_model=list[AndroidScanOut],
)
async def list_android_scans(
    current_user: CurrentUser,
    android_service: Annotated[
        AndroidRunService, Depends(get_android_run_service)
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: int = 25,
):
    """Recent android runs the caller can see; rows outside the
    caller's project membership are filtered out before serialization.
    """
    access = await _member_projects(session, current_user)
    runs = await android_service.list_recent(limit=limit)
    visible = [
        r
        for r in runs
        if _run_visible_to(run_project_id=r.project_id, access=access)
    ]
    return [_android_out(r) for r in visible]


# ---------- ticket 47-02: package registry preview-first ingest ----------


class PreviewRequest(BaseModel):
    coord: str = Field(min_length=1, max_length=2048)


class PreviewResponse(BaseModel):
    coord: str
    resolved_url: str
    sha256: str
    size_bytes: int
    kind: ArtifactKind
    declared_version: str
    license: str
    dependencies: list[str]
    extras: dict[str, str]
    scratch_token: str

    @classmethod
    def from_preview(cls, preview: RegistryPreview) -> "PreviewResponse":
        return cls(
            coord=preview.coord,
            resolved_url=preview.resolved_url,
            sha256=preview.sha256,
            size_bytes=preview.size_bytes,
            kind=preview.kind,
            declared_version=preview.declared_version,
            license=preview.license,
            dependencies=list(preview.dependencies),
            extras=dict(preview.extras),
            scratch_token=preview.scratch_token,
        )


class CommitRequest(BaseModel):
    scratch_token: str = Field(min_length=1, max_length=256)
    target_id: uuid.UUID


@router.post(
    "/preview",
    response_model=PreviewResponse,
)
async def preview_coord(
    _current_user: CurrentUser,
    body: PreviewRequest,
    preview_service: Annotated[PreviewService, Depends(get_preview_service)],
):
    """Resolve a PURL, fetch from an allowlisted registry, detect kind,
    extract metadata. Nothing is persisted — operator confirms via commit."""
    try:
        preview = preview_service.preview(body.coord)
    except InvalidPurl as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": "invalid_purl", "detail": str(exc)},
        ) from exc
    except UnsupportedCoordType as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": "unsupported_coord_type", "detail": str(exc)},
        ) from exc
    except AllowlistViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": "registry_not_allowed", "detail": str(exc)},
        ) from exc
    except SkopeoRequired as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail={"reason": "skopeo_required", "detail": str(exc)},
        ) from exc
    except KindMismatch as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"reason": "kind_mismatch", "detail": str(exc)},
        ) from exc
    except PypiIndexError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"reason": "pypi_index_error", "detail": str(exc)},
        ) from exc
    except FetchFailed as exc:
        http_status = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if "exceeded" in str(exc) or "Content-Length" in str(exc)
            else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(
            status_code=http_status,
            detail={"reason": "fetch_failed", "detail": str(exc)},
        ) from exc
    return PreviewResponse.from_preview(preview)


@router.post(
    "/commit",
    response_model=ArtifactIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def commit_preview(
    _current_user: CurrentUser,
    body: CommitRequest,
    service: Annotated[ArtifactService, Depends(get_service)],
    preview_service: Annotated[PreviewService, Depends(get_preview_service)],
    source_service: Annotated[BinarySourceService, Depends(get_source_service)],
):
    """Promote a scratched preview into a content-addressed Artifact row.

    Spec: a sha256 collision on the same target returns 409 with the
    existing row in the body so the UI can de-dupe without a second call.

    47-05: on genuine first-ingest, attaches a BinarySource(kind=REGISTRY)
    row so the UI's binary-source-chips can link straight back to the
    registry page the operator pulled this from.
    """
    token = preview_service.claim_scratch(body.scratch_token)
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "scratch_expired_or_missing",
                "detail": "preview token not found or past TTL",
            },
        )
    try:
        result = await service.ingest_local_path(token.path, body.target_id)
    except IngestFailure as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": exc.code.value, "detail": exc.detail},
        ) from exc
    response = await _to_response(result, service)
    if not result.was_new_blob and not result.was_new_link:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "reason": "artifact_exists",
                "detail": "artifact already linked to this target",
                "existing": response.model_dump(mode="json"),
            },
        )
    if result.was_new_blob:
        try:
            coord = parse_purl(token.coord)
            plan = resolve_coord(coord)
        except (InvalidPurl, UnsupportedCoordType):
            # Preview must have resolved for the token to exist, so this
            # is near-impossible — but if it ever happens, log nothing
            # and skip the source row. The blob is already committed.
            pass
        else:
            provider = _COORD_PROVIDER.get(
                coord.type, BinarySourceProvider.UNKNOWN
            )
            await source_service.attach(
                binary_id=result.binary.id,
                kind=BinarySourceKind.REGISTRY,
                provider=provider,
                url=plan.url,
                confidence=BinarySourceConfidence.OPERATOR_VERIFIED,
                added_by=getattr(_current_user, "email", None),
            )
            await service.session.commit()
    return response
