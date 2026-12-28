"""POST /evidence/ingest — researcher-supplied browser-capture bundles.

[sidecar-ok: new route file in api/app/api/v1/ for a new resource
family (evidence bundles). Follows the one-file-per-endpoint-family
pattern already used by artifacts.py, binary_findings.py, bounty_reports.py
— each resource family owns its own module and is registered in
app/api/router.py. Not a parallel router, not a new base class.]

Shape:

    multipart/form-data
    har          UploadFile      (required, JSON, HAR 1.2 shape)
    screenshot   UploadFile[]    (optional, repeated, PNG/JPEG)
    metadata     UploadFile      (optional, JSON: account_label, run_id, note)
    target_id    Form(UUID)      (required, must exist)

All limits + validation are enforced in the service layer; this route
is a thin bearer-authed adapter that:
  1. requires CurrentUser (route-level auth guard, same as artifacts.py)
  2. verifies target_id resolves to a real Target row (404 if not)
  3. reads each file part into memory with an explicit size cap
  4. delegates to EvidenceBundleService.ingest
  5. commits the bundle row inside the request's session transaction

The researcher's own filenames are never echoed back as storage paths.
Storage directory name is a fresh uuid4 the server picks.
"""

from __future__ import annotations

import uuid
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
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.database import get_session
from shared.definitions.retention import MEDIA_ROOT
from shared.models.evidence_bundle import (
    MAX_HAR_BYTES,
    MAX_SCREENSHOT_BYTES,
    MAX_SCREENSHOTS,
    EvidenceBundle,
)
from shared.models.target import Target
from shared.services.evidence_bundle import (
    EvidenceBundleIngestError,
    EvidenceBundleService,
    MetadataIn,
    ScreenshotIn,
    UnauthorizedTarget,
    assert_target_access,
)
from shared.services.evidence_bundle.service import validate_metadata_envelope
from shared.services.project_access import member_projects


router = APIRouter(prefix="/evidence", tags=["evidence"])


class EvidenceBundleResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    account_label: str
    run_id: str | None
    har_sha256: str
    har_bytes: int
    screenshot_count: int
    screenshot_total_bytes: int
    storage_dir: str
    redaction_notice: str


def _raise(exc: EvidenceBundleIngestError) -> None:
    oversize_codes = {
        "har.oversize",
        "screenshots.oversize",
        "metadata.oversize",
    }
    http = (
        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
        if exc.code in oversize_codes
        else status.HTTP_400_BAD_REQUEST
    )
    raise HTTPException(
        status_code=http, detail={"reason": exc.code, "detail": exc.detail}
    )


async def _read_capped(
    file: UploadFile, *, cap: int, label: str
) -> bytes:
    """Read an UploadFile with a hard byte ceiling. Reads cap+1 so an
    oversize body is rejected without pulling the whole thing into
    memory."""
    data = await file.read(cap + 1)
    if len(data) > cap:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail={
                "reason": f"{label}.oversize",
                "detail": f"{label} must be <= {cap} bytes",
            },
        )
    return data


@router.post(
    "/ingest",
    response_model=EvidenceBundleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_evidence_bundle(
    current_user: CurrentUser,
    session: Annotated[AsyncSession, Depends(get_session)],
    target_id: Annotated[uuid.UUID, Form()],
    har: Annotated[UploadFile, File(description="HAR 1.2 JSON")],
    screenshot: Annotated[
        list[UploadFile] | None,
        File(description="PNG or JPEG screenshots (repeat)"),
    ] = None,
    metadata: Annotated[
        UploadFile | None,
        File(description="JSON object: account_label, run_id, note"),
    ] = None,
):
    # 1. Target existence AND project-scoped authorization.
    # assert_target_access lives in the service so it's unit-testable
    # without FastAPI; cross-project attach + non-existent target
    # both hit the same 404 shape — no existence oracle.
    target = await session.get(Target, target_id)
    access = await member_projects(session, current_user)
    try:
        if target is None:
            raise UnauthorizedTarget("target does not exist")
        assert_target_access(
            target_project_id=target.project_id, access=access
        )
    except UnauthorizedTarget:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "target.not_found",
                "detail": (
                    "target_id does not resolve to a target this user "
                    "is authorized to attach evidence to"
                ),
            },
        ) from None

    # 2. Cap screenshot count BEFORE reading any body.
    shots = screenshot or []
    if len(shots) > MAX_SCREENSHOTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "reason": "screenshots.too_many",
                "detail": f"at most {MAX_SCREENSHOTS} screenshots per bundle",
            },
        )

    # 3. Read each part with a server-side cap.
    har_bytes = await _read_capped(har, cap=MAX_HAR_BYTES, label="har")
    shot_blobs: list[ScreenshotIn] = []
    for i, part in enumerate(shots):
        data = await _read_capped(
            part, cap=MAX_SCREENSHOT_BYTES, label=f"screenshot[{i}]"
        )
        shot_blobs.append(ScreenshotIn(data=data))

    # 4. Parse the metadata envelope with its own cap.
    if metadata is not None:
        meta_bytes = await _read_capped(
            metadata, cap=16 * 1024, label="metadata"
        )
        try:
            meta = validate_metadata_envelope(meta_bytes)
        except EvidenceBundleIngestError as exc:
            _raise(exc)
            raise  # unreachable; keeps mypy happy
    else:
        meta = MetadataIn()

    # 5. Hand to the service — this does the HAR shape check, image
    # magic-byte check, and the private-storage write.
    service = EvidenceBundleService(media_root=MEDIA_ROOT)
    try:
        result = service.ingest(
            target_id=target_id,
            uploader_id=current_user.id,
            har=har_bytes,
            screenshots=shot_blobs,
            metadata=meta,
        )
    except EvidenceBundleIngestError as exc:
        _raise(exc)
        raise  # unreachable

    # 6. Commit the row. The service never touches the DB — it handed
    # us an EvidenceBundle object to add to the session.
    session.add(result.bundle)
    await session.commit()
    await session.refresh(result.bundle)

    row: EvidenceBundle = result.bundle
    return EvidenceBundleResponse(
        id=row.id,
        target_id=row.target_id,
        account_label=row.account_label,
        run_id=row.run_id,
        har_sha256=row.har_sha256,
        har_bytes=row.har_bytes,
        screenshot_count=row.screenshot_count,
        screenshot_total_bytes=row.screenshot_total_bytes,
        storage_dir=row.storage_dir,
        redaction_notice=result.redaction_notice,
    )
