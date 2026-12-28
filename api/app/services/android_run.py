"""Ticket 42 — AndroidRunService.

Queue + status endpoints for Android dynamic analysis runs. Celery
task picks up queued rows, invokes the configured runtime adapter,
persists findings into `result_json`. v1 ships the stub adapter only.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session as SyncSession
from sqlmodel import select

from shared.definitions.retention import MEDIA_ROOT
from shared.logging import get_logger
from shared.models.android_run import AndroidRun, AndroidRunState
from shared.services.android_runtime import build_adapter
from shared.utils.datetime import utc_now


logger = get_logger(__name__)


class AndroidRunService:
    def __init__(self, session: AsyncSession, media_root: Path = MEDIA_ROOT):
        self.session = session
        self.media_root = media_root

    async def queue(
        self,
        *,
        binary_id: uuid.UUID,
        runtime: str,
        frida_scripts: list[str],
        test_plan: str | None,
        project_id: uuid.UUID | None,
    ) -> AndroidRun:
        row = AndroidRun(
            binary_id=binary_id,
            runtime=runtime,
            frida_scripts=frida_scripts,
            test_plan=test_plan,
            project_id=project_id,
            state=AndroidRunState.QUEUED.value,
        )
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def get(self, run_id: uuid.UUID) -> AndroidRun | None:
        return await self.session.get(AndroidRun, run_id)

    async def list_recent(self, limit: int = 25) -> list[AndroidRun]:
        rows = (
            await self.session.execute(
                select(AndroidRun)
                .order_by(AndroidRun.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()
        return list(rows)

    async def list_for_binary(
        self, binary_id: uuid.UUID, limit: int = 10
    ) -> list[AndroidRun]:
        """Recent Android runs scoped to one binary. Used by the binary
        detail page's live runs panel."""
        rows = (
            await self.session.execute(
                select(AndroidRun)
                .where(AndroidRun.binary_id == binary_id)
                .order_by(AndroidRun.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()
        return list(rows)


def execute_run_sync(
    session: SyncSession,
    run_id: uuid.UUID,
    media_root: Path = MEDIA_ROOT,
) -> dict:
    """Celery task body — invoke the runtime, write back the result."""
    import asyncio

    row = session.get(AndroidRun, run_id)
    if row is None:
        return {"skipped": "run not found", "run_id": str(run_id)}
    if row.state != AndroidRunState.QUEUED.value:
        return {"skipped": f"not queued: {row.state}", "run_id": str(run_id)}

    # Resolve the APK blob path. Lazy import so the module loads cleanly
    # in the test bootstrap without the artifact_ingest chain.
    try:
        from shared.services.artifact_ingest.ingest import blob_path
        apk_path = blob_path(media_root, _apk_sha256_for(session, row.binary_id))
    except Exception as exc:
        row.state = AndroidRunState.FAILED.value
        row.stderr_tail = f"resolve apk path: {exc}"[:2000]
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "resolve", "detail": str(exc)[:200]}

    try:
        adapter = build_adapter(row.runtime)
    except NotImplementedError as exc:
        row.state = AndroidRunState.FAILED.value
        row.stderr_tail = str(exc)
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "runtime", "detail": str(exc)}

    row.state = AndroidRunState.RUNNING.value
    row.started_at = utc_now()
    session.add(row)
    session.commit()

    # project_id enables per-message SSE broadcast on the stock
    # project:<uuid> channel. Without it the run still works — the
    # runner just stays silent on the event bus.
    try:
        result = asyncio.run(
            adapter.run(
                run_id=str(row.id),
                binary_id=str(row.binary_id),
                apk_path=Path(apk_path),
                frida_scripts=list(row.frida_scripts or []),
                test_plan=row.test_plan,
                project_id=str(row.project_id) if row.project_id else None,
            )
        )
    except Exception as exc:
        logger.exception("android: adapter crashed")
        row.state = AndroidRunState.FAILED.value
        row.stderr_tail = f"crash: {exc}"[:2000]
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "crash", "detail": str(exc)[:200]}

    row.state = (
        AndroidRunState.SUCCEEDED.value
        if result.exit_code == 0
        else AndroidRunState.FAILED.value
    )
    row.exit_code = result.exit_code
    row.stderr_tail = result.stderr[-2000:] if result.stderr else None
    row.result_json = _serialize(result)
    row.finished_at = utc_now()
    session.add(row)
    session.commit()

    bridged = 0
    if row.state == AndroidRunState.SUCCEEDED.value:
        # Route findings into BinaryFinding so they land on the
        # Vulnerabilities view / dashboard / triage UI, the same
        # as strix source-mode findings do. Failed runs skip the
        # bridge — ADR-0004 bars fabricated findings.
        bridged = _bridge_findings_to_binary(session, row)

    return {
        "run_id": str(run_id),
        "state": row.state,
        "findings": len(result.findings),
        "bridged": bridged,
    }


def _bridge_findings_to_binary(session: SyncSession, row) -> int:
    """Write AndroidRun findings as BinaryFinding rows.

    Uses the same upsert constraint + fingerprint shape BinaryFinding
    ingest and strix source use, so re-running against the same APK
    does not create duplicates. Returns the number of finding rows
    written (= rows in the upsert, not just new inserts).
    """
    from shared.models.binary import BinaryFinding
    from shared.services.android_runtime.bridge import (
        android_findings_to_binary_rows,
    )
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    rows = android_findings_to_binary_rows(
        row.result_json,
        binary_id=row.binary_id,
        project_id=row.project_id,
        runtime=row.runtime,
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


def _apk_sha256_for(session: SyncSession, binary_id: uuid.UUID) -> str:
    """Lazy import of Binary so the service module stays test-friendly."""
    from shared.models.binary import Binary

    row = session.get(Binary, binary_id)
    if row is None:
        raise LookupError(f"binary {binary_id} not found")
    return row.sha256


def _serialize(result) -> dict:
    return {
        "run_id": result.run_id,
        "binary_id": result.binary_id,
        "runtime": result.runtime,
        "exit_code": result.exit_code,
        "finished_at": result.finished_at.isoformat(),
        "findings": [
            {
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "description": f.description,
                "evidence": dict(f.evidence),
            }
            for f in result.findings
        ],
    }
