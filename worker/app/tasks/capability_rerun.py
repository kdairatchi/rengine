"""Celery task — execute an approved `InvestigationPlan` of kind
`CAPABILITY_RERUN` and persist the result as evidence on the finding.

Wired from the plan-approval endpoint:

    if plan.kind == PlanKind.CAPABILITY_RERUN.value:
        from app.tasks.capability_rerun import run_plan
        run_plan.delay(str(plan.id))

The task is deliberately thin — the heavy lifting lives in
`app.services.investigate.rerun_executor.execute_capability_rerun`, which
is pure async Python with full unit coverage (ticket 19b tests).
"""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

from celery import shared_task

from app.database import get_sync_session
from app.services.investigate.rerun_executor import execute_capability_rerun
from shared.definitions.investigate import PlanKind, PlanState
from shared.services.artifact_ingest.ingest import blob_path as binary_blob_path
from shared.definitions.retention import MEDIA_ROOT
from shared.logging import get_logger
from shared.models.binary import Binary
from shared.models.investigate import InvestigationPlan
from shared.models.vulnerability import Vulnerability
from shared.utils.datetime import utc_now

logger = get_logger(__name__)


@shared_task(name="app.tasks.capability_rerun.run_plan", bind=True, max_retries=1)
def run_plan(self, plan_id: str) -> dict:
    """Load plan → resolve binary blob → execute capability → persist result.

    Single-plan task: idempotent via PlanState (plans in RUNNING/DONE are
    skipped to tolerate the Celery re-delivery window).
    """
    with get_sync_session() as session:
        plan = session.get(InvestigationPlan, uuid.UUID(plan_id))
        if plan is None:
            return {"skipped": "plan not found", "plan_id": plan_id}
        if plan.kind != PlanKind.CAPABILITY_RERUN.value:
            return {
                "skipped": "wrong kind",
                "kind": plan.kind,
                "plan_id": plan_id,
            }
        if plan.state not in (PlanState.APPROVED.value, PlanState.RUNNING.value):
            return {"skipped": f"not approved: {plan.state}", "plan_id": plan_id}
        if not plan.capability_name:
            _fail(session, plan, "missing capability_name")
            return {"failed": "missing capability_name", "plan_id": plan_id}

        # Resolve the finding's binary from its matched_at prefix
        vuln = session.get(Vulnerability, plan.investigation_id)
        matched_at = (vuln.matched_at or "") if vuln else ""
        binary = _find_binary_for_finding(session, matched_at, plan.comparison_sha256)
        if binary is None:
            _fail(session, plan, "no binary for finding")
            return {"failed": "no binary", "plan_id": plan_id}

        blob_path = binary_blob_path(MEDIA_ROOT, binary.sha256)
        if not Path(blob_path).exists():
            _fail(session, plan, "blob missing on disk")
            return {"failed": "blob missing", "plan_id": plan_id}

        plan.state = PlanState.RUNNING.value
        plan.updated_at = utc_now()
        session.commit()

        try:
            result = asyncio.run(
                execute_capability_rerun(
                    plan_id=str(plan.id),
                    capability_name=plan.capability_name,
                    original_template_id=vuln.template_id if vuln else "",
                    binary_sha256=binary.sha256,
                    binary_blob_path=str(blob_path),
                    comparison_sha256=plan.comparison_sha256,
                )
            )
        except (PermissionError, LookupError, FileNotFoundError) as exc:
            _fail(session, plan, f"{type(exc).__name__}: {exc}")
            return {
                "failed": f"{type(exc).__name__}: {exc}",
                "plan_id": plan_id,
            }

        plan.state = PlanState.DONE.value
        plan.result = result.ladder.value
        plan.updated_at = utc_now()
        session.commit()

    logger.info(
        "capability rerun done",
        plan=plan_id,
        ladder=result.ladder.value,
        exit=result.exit_code,
    )
    return {
        "done": True,
        "plan_id": plan_id,
        "ladder": result.ladder.value,
        "exit_code": result.exit_code,
        "note": result.note,
    }


def _fail(session, plan: InvestigationPlan, reason: str) -> None:
    plan.state = PlanState.FAILED.value
    plan.refusal_reason = reason[:24]
    plan.updated_at = utc_now()
    session.commit()


def _find_binary_for_finding(
    session, matched_at: str, comparison_sha256: str | None
) -> Binary | None:
    """Resolve the Binary this plan's rerun should run against.

    If `comparison_sha256` is set, use that. Otherwise parse the
    finding's `matched_at` for the `{scheme}://{sha256}/...` shape that
    our providers emit (`elf://...`, `apk://...`, `strings://...`, `rea://...`).
    """
    if comparison_sha256:
        return session.query(Binary).filter(Binary.sha256 == comparison_sha256).first()
    for scheme in ("elf://", "apk://", "strings://", "rea://"):
        if matched_at.startswith(scheme):
            rest = matched_at[len(scheme) :]
            sha = rest.split("/", 1)[0] if "/" in rest else rest
            return session.query(Binary).filter(Binary.sha256 == sha).first()
    return None
