"""Ticket 40b — StrixRun row.

One row per Strix invocation. Holds enough state for the API to show
progress (queued → running → done/failed) and enough result data for
operators to read findings without hitting the Strix workspace dir.

Not bridged to Vulnerability yet — that's ticket 40c. Operator reads
findings from `result_json` via `GET /api/v1/artifacts/strix/scans/{id}`.
"""

from __future__ import annotations

import decimal
import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index, Numeric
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
    """One Strix invocation.

    Extended in Phase 1 (Decision A: one model, one migration) with
    the columns the master-prompt's §1.5 run record schema wants.
    Pre-existing URL-mode and source-mode services write to the same
    table with `campaign_id=NULL` + `provider="strix"`; the Phase 3
    runner is the first caller to populate the Phase-1 columns.
    """

    __tablename__ = "strix_runs"
    __table_args__ = (
        Index("ix_strix_runs_state", "state"),
        Index("ix_strix_runs_connection", "ai_connection_id"),
        Index("ix_strix_runs_campaign", "campaign_id"),
        Index("ix_strix_runs_provider", "provider"),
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
    # Decimal money — Phase 3b-α conversion from Float (per operator
    # Phase 3a.1 note). Callers at HTTP boundaries may still pass
    # float; the service layer coerces via `decimal.Decimal(str(v))`
    # before construction.
    max_budget_usd: decimal.Decimal = SQLField(
        default=decimal.Decimal("2"),
        sa_type=Numeric(12, 6),
    )
    max_turns: int = SQLField(default=50)
    instruction: str | None = text_column()
    result_json: dict = json_dict()
    stderr_tail: str | None = text_column()
    exit_code: int | None = SQLField(default=None)
    created_at: datetime = SQLField(default_factory=utc_now, index=True)
    started_at: datetime | None = SQLField(default=None)
    finished_at: datetime | None = SQLField(default=None)

    # --- Phase 1 extensions (Decision A) -----------------------------
    # Nullable so pre-Phase-1 services keep writing without
    # knowing about campaigns. The Phase 3 campaign_analysis runner
    # always sets it.
    campaign_id: uuid.UUID | None = SQLField(default=None)
    # Always "strix" today; present so the cross-provider ledger +
    # correlation view can join without hard-coding the provider.
    provider: str = SQLField(default="strix", max_length=24)
    # Full scope snapshot taken at run start — the targets passed to
    # the container, the resolved host-IP set, and (once PR #1 lands)
    # whatever Strix tool-dispatcher scope-allowlist refused. Audit
    # evidence that the guard was alive.
    scope_snapshot: dict = json_dict()
    # Hash of the StrixRunConfig that produced this run; lets the UI
    # answer "is this a dup of an earlier run" without diffing JSON.
    config_hash: str | None = SQLField(default=None, max_length=64)
    # LLM spend reported by Strix (--max-budget accounting). Capped
    # by max_budget_usd; may overshoot slightly per Strix's known
    # in-flight-request limitation.
    spent_usd: decimal.Decimal = SQLField(
        default=decimal.Decimal("0"),
        sa_type=Numeric(12, 6),
    )
    tokens_in: int = SQLField(default=0)
    tokens_out: int = SQLField(default=0)
    # Absolute path on the worker FS to the hash-chained JSONL audit
    # log for this run. NULL until Phase 3 lands the writer.
    audit_log_path: str | None = SQLField(default=None, max_length=1024)
    # Denormalized convenience — count of normalized findings written
    # to ProviderFinding for this run. Kept in sync by the runner so
    # the dashboard doesn't COUNT(*) every render.
    findings_count: int = SQLField(default=0)
    # Phase 4 reuse of Strix's own `strix view` web UI — port the
    # viewer sidecar binds inside its container, allocated from a
    # pool per run and proxied by rengine's FastAPI with auth. NULL
    # until Phase 4-08 spawns the sidecar. Landed in Phase 2's
    # migration so Phase 3's schema work stays focused on findings.
    view_port: int | None = SQLField(default=None)
