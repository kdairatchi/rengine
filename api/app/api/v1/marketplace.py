"""Ticket 44a — /marketplace API."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.database import get_session
from app.services.marketplace import MarketplaceService


router = APIRouter(prefix="/marketplace", tags=["marketplace"])


def get_marketplace_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> MarketplaceService:
    return MarketplaceService(session)


class PackOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    kind: str
    state: str
    description: str
    source_url: str | None
    version: str | None
    refresh_cron: str | None
    installed_at: str | None
    last_refreshed_at: str | None
    last_error: str | None


class PackDetailOut(PackOut):
    install_recipe: str | None
    install_timeout_sec: int
    last_install_log: str | None
    metadata: dict


@router.get("/packs", response_model=list[PackOut])
async def list_packs(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    kind: str | None = Query(default=None, max_length=24),
    state: str | None = Query(default=None, max_length=24),
):
    """List packs, filterable by kind + state."""
    packs = await svc.list_packs(kind=kind, state=state)
    return [p.__dict__ for p in packs]


@router.get("/packs/{slug}", response_model=PackDetailOut)
async def get_pack(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return PackDetailOut(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
        install_recipe=row.install_recipe,
        install_timeout_sec=row.install_timeout_sec,
        last_install_log=row.last_install_log,
        metadata=row.metadata_json or {},
    )
