"""Ticket 42 — AndroidRun row.

One row per Android dynamic-analysis invocation. Mirrors StrixRun's
lifecycle (queued → running → succeeded|failed) so the UI reads both
the same way. Runtime slot is pluggable: `redroid` (real container +
Frida scripts, implemented) or `mobsf` (reserved for a future
adapter). A worker without the runtime installed raises
NotImplementedError at adapter build time — the service never
fabricates results.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, json_list, text_column
from shared.utils.datetime import utc_now


class AndroidRunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AndroidRuntime(StrEnum):
    # Only runtimes that run real analysis are listed. Add a new value
    # ONLY when the adapter under shared/services/android_runtime/ is
    # implemented and returns observations from the actual device.
    REDROID = "redroid"
    MOBSF = "mobsf"


ANDROID_RUN_STATES: tuple[str, ...] = tuple(s.value for s in AndroidRunState)
ANDROID_RUNTIMES: tuple[str, ...] = tuple(r.value for r in AndroidRuntime)


class AndroidRun(SQLModel, table=True):
    __tablename__ = "android_runs"
    __table_args__ = (
        Index("ix_android_runs_state", "state"),
        Index("ix_android_runs_binary", "binary_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    binary_id: uuid.UUID = SQLField(index=True)
    state: str = SQLField(
        default=AndroidRunState.QUEUED.value, max_length=20
    )
    runtime: str = SQLField(
        default=AndroidRuntime.REDROID.value, max_length=20
    )
    project_id: uuid.UUID | None = SQLField(default=None, index=True)
    frida_scripts: list = json_list()
    test_plan: str | None = text_column()
    result_json: dict = json_dict()
    stderr_tail: str | None = text_column()
    exit_code: int | None = SQLField(default=None)
    created_at: datetime = SQLField(default_factory=utc_now, index=True)
    started_at: datetime | None = SQLField(default=None)
    finished_at: datetime | None = SQLField(default=None)
