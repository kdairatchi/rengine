import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentSuperuser, CurrentUser
from app.core.database import get_session
from app.services.ai_settings import AiSettingsService, call_cursor
from shared.definitions.ai import MAX_CALLS_PAGE
from shared.models.ai import (
    AiCallPage,
    AiConnectionCreate,
    AiConnectionRead,
    AiConnectionUpdate,
    AiModelList,
    AiModelsRequest,
    AiSettingsUpdate,
    AiStatus,
    AiTestRequest,
    AiTestResult,
)
from shared.models.user import User
from pydantic import BaseModel, HttpUrl
from shared.services.ai import local_discovery

router = APIRouter(prefix="/ai", tags=["ai"])


class LocalEndpointOut(BaseModel):
    """Ticket 46 — one discovered local AI endpoint."""
    base_url: str
    server_hint: str
    models: list[str]
    error: str | None = None


class LocalDiscoverOut(BaseModel):
    """Ticket 46 — full discover result.

    `endpoints` holds responders. `candidates_tried` echoes the list
    actually probed so the operator can see what the env var expanded
    to and whether their custom entry made it in.
    """
    endpoints: list[LocalEndpointOut]
    candidates_tried: list[str]


class LocalProbeIn(BaseModel):
    base_url: HttpUrl


@router.get("/local/discover", response_model=LocalDiscoverOut)
async def discover_local(_current_user: CurrentUser):
    """Probe every LOCAL_AI_ENDPOINTS candidate; return responders.

    Falls back to DEFAULT_CANDIDATES (LM Studio/Ollama/llama.cpp on
    host.docker.internal + localhost) when the env is unset. The
    operator overrides by setting LOCAL_AI_ENDPOINTS in the API
    container's compose env — one URL per entry, comma-separated.
    """
    tried = local_discovery.candidates_from_env()
    found = await local_discovery.discover(tried)
    return LocalDiscoverOut(
        endpoints=[
            LocalEndpointOut(
                base_url=e.base_url, server_hint=e.server_hint,
                models=e.models, error=e.error,
            )
            for e in found
        ],
        candidates_tried=tried,
    )


@router.post("/local/probe", response_model=LocalEndpointOut)
async def probe_local(_current_user: CurrentUser, body: LocalProbeIn):
    """Probe one operator-supplied URL (no env dependence)."""
    result = await local_discovery.probe_custom(str(body.base_url))
    return LocalEndpointOut(
        base_url=result.base_url, server_hint=result.server_hint,
        models=result.models, error=result.error,
    )


def _owner(user: User) -> uuid.UUID | None:
    return None if user.is_superuser else user.id


Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("/status", response_model=AiStatus)
async def ai_status(current_user: CurrentUser, session: Session):
    return await AiSettingsService(session).status(
        full=current_user.is_superuser, owner=_owner(current_user)
    )


@router.get("/calls", response_model=AiCallPage)
async def recent_calls(
    user: CurrentUser,
    session: Session,
    limit: Annotated[int, Query(ge=1, le=MAX_CALLS_PAGE, description="Rows")] = (
        MAX_CALLS_PAGE
    ),
    before: Annotated[
        str | None,
        Query(
            max_length=100,
            description="The at and id of the last row of the previous page, "
            "joined by a comma",
        ),
    ] = None,
):
    return await AiSettingsService(session).calls(
        limit, call_cursor(before), _owner(user)
    )


@router.get("/catalog", response_model=dict)
async def ai_catalog(_current_user: CurrentUser):
    return AiSettingsService.catalog()


@router.patch("/settings", response_model=AiStatus)
async def update_ai(_admin: CurrentSuperuser, session: Session, body: AiSettingsUpdate):
    return await AiSettingsService(session).update(body)


@router.get("/connections", response_model=list[AiConnectionRead])
async def list_connections(current_user: CurrentUser, session: Session):
    return await AiSettingsService(session).connections(full=current_user.is_superuser)


@router.post(
    "/connections",
    response_model=AiConnectionRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_connection(
    _admin: CurrentSuperuser, session: Session, body: AiConnectionCreate
):
    return await AiSettingsService(session).create_connection(body)


@router.patch("/connections/{connection_id}", response_model=AiConnectionRead)
async def update_connection(
    connection_id: uuid.UUID,
    _admin: CurrentSuperuser,
    session: Session,
    body: AiConnectionUpdate,
):
    return await AiSettingsService(session).update_connection(connection_id, body)


@router.delete("/connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_connection(
    connection_id: uuid.UUID, _admin: CurrentSuperuser, session: Session
):
    await AiSettingsService(session).delete_connection(connection_id)


@router.post("/connections/{connection_id}/use", response_model=AiConnectionRead)
async def use_connection(
    connection_id: uuid.UUID, _admin: CurrentSuperuser, session: Session
):
    return await AiSettingsService(session).use_connection(connection_id)


@router.post("/connections/{connection_id}/test", response_model=AiTestResult)
async def test_connection(
    connection_id: uuid.UUID, admin: CurrentSuperuser, session: Session
):
    return await AiSettingsService(session).test_connection(connection_id, admin.id)


@router.post("/models", response_model=AiModelList)
async def list_models(
    _admin: CurrentSuperuser, session: Session, body: AiModelsRequest
):
    return await AiSettingsService(session).models(body)


@router.post("/test", response_model=AiTestResult)
async def test_ai(admin: CurrentSuperuser, session: Session, body: AiTestRequest):
    return await AiSettingsService(session).test(body, admin.id)


@router.delete("/cache", response_model=dict)
async def clear_ai_cache(_admin: CurrentSuperuser, session: Session):
    removed = await AiSettingsService(session).clear_cache()
    return {"removed": removed}
