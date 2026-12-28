"""Ticket 44a — /marketplace API."""

from __future__ import annotations

import dataclasses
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
    refresh_interval_sec: int | None = None
    next_refresh_at: str | None = None
    installed_at: str | None
    last_refreshed_at: str | None
    last_error: str | None


class PackDetailOut(PackOut):
    install_recipe: str | None
    install_timeout_sec: int
    last_install_log: str | None
    metadata: dict


def _pack_out(row) -> PackOut:
    """Ticket 44c: shared PackOut constructor that carries the new
    schedule fields. One source of truth across install/disable/schedule
    endpoint responses."""
    return PackOut(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        refresh_interval_sec=getattr(row, "refresh_interval_sec", None),
        next_refresh_at=(
            row.next_refresh_at.isoformat() if row.next_refresh_at else None
        ),
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
    )


@router.get("/packs", response_model=list[PackOut])
async def list_packs(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    kind: str | None = Query(default=None, max_length=24),
    state: str | None = Query(default=None, max_length=24),
):
    """List packs, filterable by kind + state."""
    packs = await svc.list_packs(kind=kind, state=state)
    return [dataclasses.asdict(p) for p in packs]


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


# ---------- ticket 44b: install + disable ----------

from shared.services.celery_dispatch import dispatch_pack_install  # noqa: E402
from app.services.marketplace import (  # noqa: E402
    PackNotFound,
    PackStateTransitionError,
)


class InstallOut(BaseModel):
    slug: str
    state: str
    detail: str


@router.post(
    "/packs/{slug}/install",
    response_model=InstallOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def install_pack(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Queue an install of this pack.

    Transitions state to installing (or refreshing when already
    installed). Celery worker runs the pack's install_recipe under a
    hard timeout. Poll GET /packs/{slug} for status transitions.
    """
    try:
        row = await svc.mark_installing(slug)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    except PackStateTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        )

    dispatch_pack_install(slug)
    return InstallOut(
        slug=row.slug,
        state=row.state,
        detail="queued; poll GET /packs/{slug} for status",
    )


class ScheduleIn(BaseModel):
    """Ticket 44c — refresh cadence. interval_sec=None clears the
    schedule; a value in [60, 2592000] enables it (clamped)."""

    interval_sec: int | None = None


@router.post("/packs/{slug}/schedule", response_model=PackOut)
async def schedule_pack(
    _current_user: CurrentUser,
    slug: str,
    body: ScheduleIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    try:
        row = await svc.set_schedule(slug, body.interval_sec)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return _pack_out(row)


class DisableIn(BaseModel):
    disabled: bool = True


@router.post("/packs/{slug}/disable", response_model=PackOut)
async def disable_pack(
    _current_user: CurrentUser,
    slug: str,
    body: DisableIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Mark pack DISABLED (operator opted out) or re-enable it.

    Disabled packs are SKIPPED by the doctor instead of warning. A
    re-enabled pack returns to `installed` when it was installed
    before, else `available`.
    """
    try:
        row = await svc.set_disabled(slug, body.disabled)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return _pack_out(row)
