"""Ticket 40b — StrixRun row.

One row per Strix invocation. Holds enough state for the API to show
progress (queued → running → done/failed) and enough result data for
operators to read findings without hitting the Strix workspace dir.

Not bridged to Vulnerability yet — that's ticket 40c. Operator reads
findings from `result_json` via `GET /api/v1/artifacts/strix/scans/{id}`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, text_column
from shared.utils.datetime import utc_now


class StrixRunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BUDGET_EXHAUSTED = "budget_exhausted"


STRIX_RUN_STATES: tuple[str, ...] = tuple(s.value for s in StrixRunState)
STRIX_RUN_TERMINAL_STATES: tuple[str, ...] = (
    StrixRunState.SUCCEEDED.value,
    StrixRunState.FAILED.value,
    StrixRunState.BUDGET_EXHAUSTED.value,
)


class StrixRun(SQLModel, table=True):
    """One Strix invocation."""

    __tablename__ = "strix_runs"
    __table_args__ = (
        Index("ix_strix_runs_state", "state"),
        Index("ix_strix_runs_connection", "ai_connection_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    target: str = SQLField(max_length=2000)
    state: str = SQLField(
        default=StrixRunState.QUEUED.value, max_length=20
    )
    ai_connection_id: uuid.UUID | None = SQLField(default=None)
    project_id: uuid.UUID | None = SQLField(default=None, index=True)
    # ticket 40c: set by source-mode runs so findings can be bridged
    # into BinaryFinding rows (triage + dashboard count come for free).
    # NULL for URL-mode runs — their findings stay in result_json.
    binary_id: uuid.UUID | None = SQLField(default=None, index=True)
    max_budget_usd: float = SQLField(default=2.0)
    max_turns: int = SQLField(default=50)
    instruction: str | None = text_column()
    result_json: dict = json_dict()
    stderr_tail: str | None = text_column()
    exit_code: int | None = SQLField(default=None)
    created_at: datetime = SQLField(default_factory=utc_now, index=True)
    started_at: datetime | None = SQLField(default=None)
    finished_at: datetime | None = SQLField(default=None)
