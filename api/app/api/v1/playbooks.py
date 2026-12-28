"""Ticket 45a — /playbooks API."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.access import ProjectId
from app.api.deps import CurrentUser
from app.core.database import get_session
from app.services.playbook import (
    PlaybookNotFound,
    PlaybookService,
    PlaybookValidationError,
)


router = APIRouter(prefix="/playbooks", tags=["playbooks"])


def get_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> PlaybookService:
    return PlaybookService(session)


Service = Annotated[PlaybookService, Depends(get_service)]


class StepIn(BaseModel):
    kind: str
    config: dict = Field(default_factory=dict)


class PlaybookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=400)
    slug: str | None = Field(default=None, max_length=80)
    target_id: uuid.UUID | None = None
    steps: list[StepIn] = Field(min_length=1, max_length=50)
    on_step_fail: str = "abort"


class PlaybookUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    target_id: uuid.UUID | None = None
    steps: list[StepIn] | None = None
    on_step_fail: str | None = None


class PlaybookOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    slug: str
    name: str
    description: str
    target_id: uuid.UUID | None
    steps: list[dict]
    on_step_fail: str
    created_at: str
    updated_at: str


class RunIn(BaseModel):
    target_id: uuid.UUID | None = None
    context: dict = Field(default_factory=dict)


class StepResultOut(BaseModel):
    idx: int
    kind: str
    config: dict
    state: str
    ref_id: str | None
    output: str | None
    started_at: str | None
    finished_at: str | None


class RunOut(BaseModel):
    id: uuid.UUID
    playbook_id: uuid.UUID
    project_id: uuid.UUID
    target_id: uuid.UUID | None
    state: str
    step_results: list[dict]
    last_error: str | None
    started_at: str | None
    finished_at: str | None
    created_at: str
    updated_at: str


def _run_to_out(run) -> RunOut:
    return RunOut(
        id=run.id,
        playbook_id=run.playbook_id,
        project_id=run.project_id,
        target_id=run.target_id,
        state=run.state,
        step_results=run.step_results_json or [],
        last_error=run.last_error,
        started_at=run.started_at.isoformat() if run.started_at else None,
        finished_at=run.finished_at.isoformat() if run.finished_at else None,
        created_at=run.created_at.isoformat(),
        updated_at=run.updated_at.isoformat(),
    )


def _book_to_out(book) -> PlaybookOut:
    return PlaybookOut(
        id=book.id,
        project_id=book.project_id,
        slug=book.slug,
        name=book.name,
        description=book.description,
        target_id=book.target_id,
        steps=book.steps,
        on_step_fail=book.on_step_fail,
        created_at=book.created_at.isoformat(),
        updated_at=book.updated_at.isoformat(),
    )


@router.get("", response_model=list[PlaybookOut])
async def list_playbooks(
    _current_user: CurrentUser,
    project_id: ProjectId,
    svc: Service,
):
    """List playbooks for the project."""
    books = await svc.list_for_project(project_id)
    return [_book_to_out(b) for b in books]


@router.post(
    "",
    response_model=PlaybookOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_playbook(
    _current_user: CurrentUser,
    project_id: ProjectId,
    data: PlaybookCreate,
    svc: Service,
):
    try:
        book = await svc.create(
            project_id=project_id,
            name=data.name,
            description=data.description,
            slug=data.slug,
            target_id=data.target_id,
            steps=[s.model_dump() for s in data.steps],
            on_step_fail=data.on_step_fail,
        )
    except PlaybookValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )
    return _book_to_out(book)


@router.get("/{slug}", response_model=PlaybookOut)
async def get_playbook(
    _current_user: CurrentUser,
    project_id: ProjectId,
    slug: str,
    svc: Service,
):
    row = await svc.get(project_id, slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="playbook not found"
        )
    from app.services.playbook import _to_read

    return _book_to_out(_to_read(row))


@router.patch("/{slug}", response_model=PlaybookOut)
async def update_playbook(
    _current_user: CurrentUser,
    project_id: ProjectId,
    slug: str,
    data: PlaybookUpdate,
    svc: Service,
):
    try:
        book = await svc.update_steps(
            project_id=project_id,
            slug=slug,
            name=data.name,
            description=data.description,
            target_id=data.target_id,
            steps=(
                [s.model_dump() for s in data.steps]
                if data.steps is not None
                else None
            ),
            on_step_fail=data.on_step_fail,
        )
    except PlaybookNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="playbook not found"
        )
    except PlaybookValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )
    return _book_to_out(book)


@router.delete("/{slug}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(
    _current_user: CurrentUser,
    project_id: ProjectId,
    slug: str,
    svc: Service,
):
    gone = await svc.delete(project_id, slug)
    if not gone:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="playbook not found"
        )


@router.post(
    "/{slug}/run",
    response_model=RunOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_playbook(
    _current_user: CurrentUser,
    project_id: ProjectId,
    slug: str,
    data: RunIn,
    svc: Service,
):
    """Queue a playbook run. Returns 202 with the run row. In 45a the
    Celery runner is stubbed — the run stays `queued` until 45b lands.
    """
    try:
        run = await svc.queue_run(
            project_id=project_id,
            slug=slug,
            target_id=data.target_id,
            context=data.context,
        )
    except PlaybookNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="playbook not found"
        )
    # Ticket 45b: hand off to the worker runner
    from shared.services.celery_dispatch import dispatch_playbook_run

    dispatch_playbook_run(str(run.id))
    return _run_to_out(run)


@router.get("/{slug}/runs", response_model=list[RunOut])
async def list_runs(
    _current_user: CurrentUser,
    project_id: ProjectId,
    slug: str,
    svc: Service,
    limit: int = 25,
):
    book = await svc.get(project_id, slug)
    if book is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="playbook not found"
        )
    runs = await svc.recent_runs_for_playbook(book.id, limit=min(limit, 100))
    return [_run_to_out(r) for r in runs]


# Separate router for /playbook-runs — polling a run doesn't need the slug
runs_router = APIRouter(prefix="/playbook-runs", tags=["playbooks"])


@runs_router.get("/{run_id}", response_model=RunOut)
async def get_run(
    _current_user: CurrentUser,
    run_id: uuid.UUID,
    svc: Service,
):
    run = await svc.get_run(run_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="run not found"
        )
    return _run_to_out(run)
