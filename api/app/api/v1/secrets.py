from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.api.result_gates import SecretsMasked, masked_refusal
from app.api.scope import SecretScope
from app.core.database import get_session
from app.services.secret import SecretService
from shared.definitions.secrets import VALUE_GROUPING
from shared.models.asset_query import QueryCountRequest, QueryCounts, QueryGroups
from shared.models.secret import (
    SecretBulkValidateRequest,
    SecretBulkValidateResponse,
    SecretCoverageRead,
    SecretDetail,
    SecretFacets,
    SecretFilter,
    SecretPage,
    SecretValidateResponse,
)

router = APIRouter(prefix="/secrets", tags=["secrets"])


def get_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> SecretService:
    return SecretService(session)


@router.post("/search", response_model=SecretPage)
async def search_secrets(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    masked: SecretsMasked,
    body: SecretFilter,
    response: Response,
):
    response.headers["Cache-Control"] = "no-store"
    return await service.search(scope, body, withheld=masked)


@router.post("/search/counts", response_model=QueryCounts)
async def secret_search_counts(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    body: QueryCountRequest,
):
    return await service.counts(scope, body.queries)


@router.get("/facets", response_model=SecretFacets)
async def secret_facets(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
):
    return await service.facets(scope)


@router.get("/coverage", response_model=SecretCoverageRead)
async def secret_coverage(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
):
    return await service.coverage(scope)


@router.post("/search/groups", response_model=QueryGroups)
async def secret_groups(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    masked: SecretsMasked,
    group_by: Annotated[str, Query(description="Group dimension key", max_length=40)],
    body: SecretFilter,
    response: Response,
):
    if masked and group_by == VALUE_GROUPING:
        raise masked_refusal()
    response.headers["Cache-Control"] = "no-store"
    return await service.groups(scope, body, group_by)


@router.get("/{secret_id}", response_model=SecretDetail)
async def get_secret(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    masked: SecretsMasked,
    secret_id: UUID,
    response: Response,
):
    detail = await service.detail(scope, secret_id, withheld=masked)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found."
        )
    response.headers["Cache-Control"] = "no-store"
    return detail


@router.post("/{secret_id}/validate", response_model=SecretValidateResponse)
async def validate_secret(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    secret_id: UUID,
    response: Response,
):
    """Run keyhound (or jwt-hack for JWTs) against this stored secret.

    Updates Secret.state to `expired` on known-invalid results and keeps
    `exposed` on live-confirmed credentials. The validator payload lands
    in Secret.meta.validation for UI rendering.
    """
    result = await service.validate(scope, secret_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found."
        )
    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("/validate/bulk", response_model=SecretBulkValidateResponse)
async def validate_secrets_bulk(
    _current_user: CurrentUser,
    service: Annotated[SecretService, Depends(get_service)],
    scope: SecretScope,
    body: SecretBulkValidateRequest,
    response: Response,
):
    """Bulk-run validators for the given secret ids under the current scope.

    Sequential inside the service (shared session, fork+exec cost dominates).
    Up to 200 ids per call. Missing / out-of-scope ids are silently skipped
    so one stale id can't poison the batch.
    """
    result = await service.validate_bulk(scope, body.secret_ids)
    response.headers["Cache-Control"] = "no-store"
    return result
