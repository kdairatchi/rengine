"""Ticket 40b — StrixRunService.

Wraps StrixService with DB lifecycle. The API endpoint queues a run;
the Celery task picks it up, flips state to RUNNING, invokes
StrixService, flips to a terminal state with the result.

The AiConnection that drives the invocation is resolved via the
existing AiSettingsService — one connection, one key, one ledger.
"""

from __future__ import annotations

import decimal
import json
import uuid
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session as SyncSession
from sqlmodel import select

from shared.definitions.retention import MEDIA_ROOT
from shared.logging import get_logger
from shared.models.ai import AiConnection
from shared.models.strix_run import StrixRun, StrixRunState
from shared.services.strix import (
    MissingStrixCredentials,
    StrixConnection,
    StrixInvocation,
    StrixRunResult,
    StrixService,
    strix_config_for,
)
from shared.utils.datetime import utc_now


logger = get_logger(__name__)

_WORKSPACES_SUBDIR = "strix_workspaces"


def _workspace_dir(media_root: Path, run_id: uuid.UUID) -> Path:
    return media_root / _WORKSPACES_SUBDIR / str(run_id)


class StrixRunService:
    """Queue + status + listing for Strix runs (async session)."""

    def __init__(self, session: AsyncSession, media_root: Path = MEDIA_ROOT):
        self.session = session
        self.media_root = media_root

    async def queue(
        self,
        *,
        target: str,
        ai_connection_id: uuid.UUID | None,
        project_id: uuid.UUID | None,
        max_budget_usd: float = 2.0,
        max_turns: int = 50,
        instruction: str | None = None,
        binary_id: uuid.UUID | None = None,
    ) -> StrixRun:
        row = StrixRun(
            target=target,
            ai_connection_id=ai_connection_id,
            project_id=project_id,
            max_budget_usd=decimal.Decimal(str(max_budget_usd)),
            max_turns=max_turns,
            instruction=instruction,
            state=StrixRunState.QUEUED.value,
            binary_id=binary_id,
        )
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def get(self, run_id: uuid.UUID) -> StrixRun | None:
        return await self.session.get(StrixRun, run_id)

    async def list_recent(self, limit: int = 25) -> list[StrixRun]:
        rows = (
            await self.session.execute(
                select(StrixRun).order_by(StrixRun.created_at.desc()).limit(limit)
            )
        ).scalars().all()
        return list(rows)

    async def list_for_binary(
        self, binary_id: uuid.UUID, limit: int = 10
    ) -> list[StrixRun]:
        """Source-mode Strix runs scoped to one binary. URL-mode runs
        have binary_id=null and never appear on the binary detail page."""
        rows = (
            await self.session.execute(
                select(StrixRun)
                .where(StrixRun.binary_id == binary_id)
                .order_by(StrixRun.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()
        return list(rows)


def _load_connection_sync(
    session: SyncSession, ai_connection_id: uuid.UUID | None
) -> StrixConnection:
    """Load + decrypt an AiConnection → StrixConnection dataclass.

    If `ai_connection_id` is None, picks the newest AiConnection in the
    DB. Fails if none exists.
    """
    from shared.services.scan_resolve import try_decrypt

    q = select(AiConnection)
    if ai_connection_id is not None:
        q = q.where(AiConnection.id == ai_connection_id)
    else:
        q = q.order_by(AiConnection.created_at.desc())
    row = session.execute(q).scalars().first()
    if row is None:
        raise MissingStrixCredentials("no AiConnection configured")
    return StrixConnection(
        provider=row.provider,
        model=row.model,
        api_key=try_decrypt(row.api_key_encrypted) or "",
        base_url=row.base_url,
    )


def execute_run_sync(
    session: SyncSession,
    run_id: uuid.UUID,
    media_root: Path = MEDIA_ROOT,
    strix_binary: str = "strix",
) -> dict:
    """The body of the Celery task: pick up a queued run, invoke
    Strix, write the result back onto the row.

    Sync session (matches capability_rerun.run_plan's pattern) so it
    runs cleanly inside Celery's sync workers.
    """
    import asyncio

    row = session.get(StrixRun, run_id)
    if row is None:
        return {"skipped": "run not found", "run_id": str(run_id)}
    if row.state != StrixRunState.QUEUED.value:
        return {
            "skipped": f"not queued: {row.state}",
            "run_id": str(run_id),
        }

    try:
        connection = _load_connection_sync(session, row.ai_connection_id)
        config = strix_config_for(connection)
    except MissingStrixCredentials as exc:
        row.state = StrixRunState.FAILED.value
        row.finished_at = utc_now()
        row.stderr_tail = f"credential error: {exc}"
        session.add(row)
        session.commit()
        return {"failed": "credentials", "detail": str(exc)}

    row.state = StrixRunState.RUNNING.value
    row.started_at = utc_now()
    session.add(row)
    session.commit()

    workspace = _workspace_dir(media_root, row.id)
    inv = StrixInvocation(
        target=row.target,
        config=config,
        run_id=str(row.id),
        workspace_dir=workspace,
        # DB column is Numeric(12,6); the service layer argv builder
        # accepts float. Convert at the boundary, not in service.py.
        max_budget_usd=float(row.max_budget_usd),
        max_turns=row.max_turns,
        instruction=row.instruction,
    )
    svc = StrixService(strix_binary=strix_binary)
    try:
        result: StrixRunResult = asyncio.run(svc.run(inv))
    except Exception as exc:  # defensive — svc.run should not raise
        logger.exception("strix: run crashed")
        row.state = StrixRunState.FAILED.value
        row.stderr_tail = f"crash: {exc}"[:2000]
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "crash", "detail": str(exc)[:200]}

    # Decide terminal state. Budget-exhausted is exit code 42 by Strix
    # convention; anything non-zero that's NOT 42 is a plain failure.
    if result.exit_code == 0:
        terminal = StrixRunState.SUCCEEDED.value
    elif result.exit_code == 42:
        terminal = StrixRunState.BUDGET_EXHAUSTED.value
    else:
        terminal = StrixRunState.FAILED.value

    row.state = terminal
    row.exit_code = result.exit_code
    row.stderr_tail = result.stderr[-2000:] if result.stderr else None
    row.result_json = _serialize_result(result)
    row.finished_at = utc_now()
    session.add(row)
    session.commit()

    # Ticket 40c: bridge findings into BinaryFinding when the run is
    # bound to a binary (source-mode via ticket 41). URL-mode runs have
    # binary_id=None and stay in result_json.
    bridged = 0
    if (
        terminal == StrixRunState.SUCCEEDED.value
        and row.binary_id is not None
        and row.result_json
    ):
        try:
            bridged = _bridge_findings_to_binary(session, row)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "strix: bridge to BinaryFinding failed: %s", exc
            )

    return {
        "run_id": str(run_id),
        "state": terminal,
        "findings": len(result.findings),
        "bridged_to_binary_findings": bridged,
    }


def _bridge_findings_to_binary(session: SyncSession, row: StrixRun) -> int:
    """Write Strix findings as BinaryFinding rows.

    Uses the same upsert constraint + fingerprint shape BinaryFinding
    ingest uses, so re-running a Strix scan on the same source does not
    create duplicates. Returns the number of finding rows written.
    """
    from shared.models.binary_finding import BinaryFinding
    from shared.services.strix.bridge import strix_findings_to_binary_rows
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    rows = strix_findings_to_binary_rows(
        row.result_json,
        binary_id=row.binary_id,
        project_id=row.project_id,
    )
    if not rows:
        return 0

    stmt = pg_insert(BinaryFinding.__table__).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_binfind_binary_fp",
        set_={
            "severity": stmt.excluded.severity,
            "cwe_ids": stmt.excluded.cwe_ids,
            "cve_ids": stmt.excluded.cve_ids,
            "description": stmt.excluded.description,
            "evidence": stmt.excluded.evidence,
            "last_seen": stmt.excluded.last_seen,
        },
    )
    session.execute(stmt)
    session.commit()
    return len(rows)


def _serialize_result(result: StrixRunResult) -> dict:
    """Turn StrixRunResult into a JSON-safe dict for `result_json`."""
    return {
        "run_id": result.run_id,
        "target": result.target,
        "exit_code": result.exit_code,
        "finished_at": result.finished_at.isoformat(),
        "findings": [
            {
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "url": f.url,
                "cwe_ids": list(f.cwe_ids),
                "cve_ids": list(f.cve_ids),
                "evidence": dict(f.evidence),
            }
            for f in result.findings
        ],
    }
