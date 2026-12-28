"""Ticket 45 — Playbook + PlaybookRun models.

A Playbook is an operator-composed, reusable recipe: an ordered list
of primitive steps (marketplace install, Strix source audit, Android
runtime scan, doctor) that fires against a target as one unit.

Each PlaybookRun captures one execution: step-by-step state, outputs,
refs to the underlying task rows (strix_runs.id, android_runs.id,
marketplace pack slug, etc.).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index, UniqueConstraint
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, json_list, text_column
from shared.utils.datetime import utc_now


class PlaybookStepKind(StrEnum):
    MARKETPLACE_INSTALL = "marketplace_install"
    STRIX_SOURCE = "strix_source"
    ANDROID_SCAN = "android_scan"
    DOCTOR = "doctor"


PLAYBOOK_STEP_KINDS: tuple[str, ...] = tuple(
    k.value for k in PlaybookStepKind
)


class PlaybookFailBehavior(StrEnum):
    CONTINUE = "continue"
    ABORT = "abort"


class PlaybookRunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    ABORTED = "aborted"


class PlaybookStepState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class Playbook(SQLModel, table=True):
    __tablename__ = "playbooks"
    __table_args__ = (
        UniqueConstraint(
            "project_id", "slug", name="uq_playbook_project_slug"
        ),
        Index("ix_playbooks_project", "project_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    project_id: uuid.UUID = SQLField(index=True)
    slug: str = SQLField(max_length=80)
    name: str = SQLField(max_length=120)
    description: str = SQLField(default="", max_length=400)
    target_id: uuid.UUID | None = SQLField(default=None)
    steps_json: list = json_list()
    on_step_fail: str = SQLField(
        default=PlaybookFailBehavior.ABORT.value, max_length=16
    )
    created_at: datetime = SQLField(default_factory=utc_now)
    updated_at: datetime = SQLField(default_factory=utc_now)


class PlaybookRun(SQLModel, table=True):
    __tablename__ = "playbook_runs"
    __table_args__ = (
        Index("ix_playbook_runs_playbook", "playbook_id"),
        Index("ix_playbook_runs_state", "state"),
        Index("ix_playbook_runs_project", "project_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    playbook_id: uuid.UUID = SQLField(index=True)
    project_id: uuid.UUID = SQLField(index=True)
    target_id: uuid.UUID | None = SQLField(default=None)
    state: str = SQLField(
        default=PlaybookRunState.QUEUED.value, max_length=16
    )
    step_results_json: list = json_list()
    context_json: dict = json_dict()
    last_error: str | None = text_column()
    started_at: datetime | None = SQLField(default=None)
    finished_at: datetime | None = SQLField(default=None)
    created_at: datetime = SQLField(default_factory=utc_now)
    updated_at: datetime = SQLField(default_factory=utc_now)
