"""Ticket 45a — PlaybookService: CRUD + run dispatch."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.logging import get_logger
from shared.models.playbook import (
    Playbook,
    PlaybookFailBehavior,
    PlaybookRun,
    PlaybookRunState,
)
from shared.services.playbook.steps import normalize_steps
from shared.utils.datetime import utc_now


logger = get_logger(__name__)


_SLUG_SUB = re.compile(r"[^a-z0-9-]+")
_SLUG_COLLAPSE = re.compile(r"-{2,}")


def slugify(name: str) -> str:
    s = _SLUG_SUB.sub("-", name.strip().lower())
    s = _SLUG_COLLAPSE.sub("-", s).strip("-")
    return (s or "playbook")[:80]


class PlaybookNotFound(Exception):
    pass


class PlaybookValidationError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class PlaybookRead:
    id: uuid.UUID
    project_id: uuid.UUID
    slug: str
    name: str
    description: str
    target_id: uuid.UUID | None
    steps: list[dict]
    on_step_fail: str
    created_at: datetime
    updated_at: datetime


def _to_read(row: Playbook) -> PlaybookRead:
    return PlaybookRead(
        id=row.id,
        project_id=row.project_id,
        slug=row.slug,
        name=row.name,
        description=row.description,
        target_id=row.target_id,
        steps=row.steps_json or [],
        on_step_fail=row.on_step_fail,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class PlaybookService:
    def __init__(self, session: AsyncSession):
        self.session = session

    # ---------- CRUD ----------

    async def list_for_project(
        self, project_id: uuid.UUID
    ) -> list[PlaybookRead]:
        rows = (
            await self.session.execute(
                select(Playbook)
                .where(Playbook.project_id == project_id)
                .order_by(Playbook.updated_at.desc())
            )
        ).scalars().all()
        return [_to_read(r) for r in rows]

    async def get(
        self, project_id: uuid.UUID, slug: str
    ) -> Playbook | None:
        return (
            await self.session.execute(
                select(Playbook).where(
                    Playbook.project_id == project_id,
                    Playbook.slug == slug,
                )
            )
        ).scalars().first()

    async def create(
        self,
        *,
        project_id: uuid.UUID,
        name: str,
        steps: list,
        slug: str | None = None,
        description: str = "",
        target_id: uuid.UUID | None = None,
        on_step_fail: str = PlaybookFailBehavior.ABORT.value,
    ) -> PlaybookRead:
        try:
            normalized = normalize_steps(steps)
        except Exception as exc:
            raise PlaybookValidationError(str(exc)) from exc
        if on_step_fail not in {b.value for b in PlaybookFailBehavior}:
            raise PlaybookValidationError(
                f"on_step_fail must be one of "
                f"{sorted(b.value for b in PlaybookFailBehavior)}"
            )

        resolved_slug = (slug or slugify(name)).strip()
        if not resolved_slug:
            raise PlaybookValidationError("slug cannot be empty")

        row = Playbook(
            project_id=project_id,
            slug=resolved_slug,
            name=name.strip(),
            description=description.strip(),
            target_id=target_id,
            steps_json=normalized,
            on_step_fail=on_step_fail,
        )
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return _to_read(row)

    async def update_steps(
        self,
        *,
        project_id: uuid.UUID,
        slug: str,
        steps: list | None = None,
        name: str | None = None,
        description: str | None = None,
        target_id: uuid.UUID | None = None,
        on_step_fail: str | None = None,
    ) -> PlaybookRead:
        row = await self.get(project_id, slug)
        if row is None:
            raise PlaybookNotFound(slug)

        if steps is not None:
            try:
                row.steps_json = normalize_steps(steps)
            except Exception as exc:
                raise PlaybookValidationError(str(exc)) from exc
        if name is not None:
            row.name = name.strip()
        if description is not None:
            row.description = description.strip()
        if target_id is not None:
            row.target_id = target_id
        if on_step_fail is not None:
            if on_step_fail not in {b.value for b in PlaybookFailBehavior}:
                raise PlaybookValidationError("invalid on_step_fail")
            row.on_step_fail = on_step_fail

        row.updated_at = utc_now()
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return _to_read(row)

    async def delete(
        self, project_id: uuid.UUID, slug: str
    ) -> bool:
        row = await self.get(project_id, slug)
        if row is None:
            return False
        await self.session.delete(row)
        await self.session.commit()
        return True

    # ---------- Runs ----------

    async def queue_run(
        self,
        *,
        project_id: uuid.UUID,
        slug: str,
        target_id: uuid.UUID | None = None,
        context: dict | None = None,
    ) -> PlaybookRun:
        row = await self.get(project_id, slug)
        if row is None:
            raise PlaybookNotFound(slug)

        effective_target = target_id or row.target_id
        # Seed step_results from the playbook's declared steps
        step_results = [
            {
                "idx": s["idx"],
                "kind": s["kind"],
                "config": s["config"],
                "state": "queued",
                "ref_id": None,
                "output": None,
                "started_at": None,
                "finished_at": None,
            }
            for s in (row.steps_json or [])
        ]

        run = PlaybookRun(
            playbook_id=row.id,
            project_id=project_id,
            target_id=effective_target,
            state=PlaybookRunState.QUEUED.value,
            step_results_json=step_results,
            context_json=context or {},
        )
        self.session.add(run)
        await self.session.commit()
        await self.session.refresh(run)
        return run

    async def get_run(self, run_id: uuid.UUID) -> PlaybookRun | None:
        return (
            await self.session.execute(
                select(PlaybookRun).where(PlaybookRun.id == run_id)
            )
        ).scalars().first()

    async def recent_runs_for_playbook(
        self, playbook_id: uuid.UUID, limit: int = 25
    ) -> list[PlaybookRun]:
        return (
            await self.session.execute(
                select(PlaybookRun)
                .where(PlaybookRun.playbook_id == playbook_id)
                .order_by(PlaybookRun.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()
