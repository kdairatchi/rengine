"""Ticket 43b — /intake/doctor endpoint.

Serves the last intake-doctor summary for a project. v1 reads an
in-memory cache written by TargetService; v2 (ticket 43c) will
persist to a real IntakeReport table so the data survives restarts
and is queryable historically.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

from app.api.dependencies.auth import CurrentUser
from app.services.target import last_intake_doctor_summary


router = APIRouter(prefix="/intake", tags=["intake"])


class IntakeDoctorItem(BaseModel):
    name: str
    status: str
    detail: str = ""
    elapsed_ms: int = 0


class IntakeDoctorSummaryOut(BaseModel):
    ok: int
    warn: int
    fail: int
    skipped: int
    worst: str | None
    items: list[IntakeDoctorItem]


@router.get(
    "/doctor",
    response_model=IntakeDoctorSummaryOut,
)
async def get_intake_doctor(
    _current_user: CurrentUser,
    project_id: uuid.UUID,
):
    """Return the last intake-doctor summary for this project.

    In v1 the summary is cached in-process by `TargetService._run_intake_doctor`
    and survives only until the api process restarts. Operator-facing
    UI should poll this after ingest to render the chip.
    """
    summary = last_intake_doctor_summary(str(project_id))
    if summary is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="no intake doctor summary cached for this project",
        )
    return summary
