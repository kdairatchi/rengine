"""Ticket 45b — Celery runner for playbook runs.

Fires each step's underlying task serially, polls the ref row for
terminal state, honors `on_step_fail=abort` to short-circuit, and
mutates the run row's step_results_json so the frontend's poll stays
current.

Design notes:
- The underlying tasks (strix, android, marketplace) all use the
  investigate queue. This runner runs on the default queue so it
  doesn't block them.
- Each step has a hard timeout (MAX_STEP_WAIT_SEC); the ref either
  reaches a terminal state within that window or the step is marked
  `timeout` and we continue/abort per policy.
- Polling cadence: every 3 seconds. Longer than UI poll (2s) by
  design so this loop doesn't thrash the DB.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from celery import shared_task

from app.database import get_sync_session
from shared.logging import get_logger


logger = get_logger(__name__)


MAX_STEP_WAIT_SEC = 1800  # 30 min per step
POLL_INTERVAL_SEC = 3


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dispatch_step(step_result: dict) -> tuple[str | None, str | None]:
    """Fire the step's underlying task. Returns (ref_id, error).

    ref_id is a stable id for the thing we'll poll:
      - marketplace_install: pack slug
      - strix_source: StrixRun.id
      - android_scan: AndroidRun.id
      - doctor: None (ran inline, synchronous)
    """
    kind = step_result["kind"]
    config = step_result["config"]
    try:
        if kind == "marketplace_install":
            from shared.services.celery_dispatch import dispatch_pack_install

            slug = config["slug"]
            dispatch_pack_install(slug)
            return slug, None

        if kind == "strix_source":
            # Strix source needs an async session; keep the sync task
            # short by using a brief asyncio.run block that opens
            # ONE async session from the shared sessionmaker.
            import asyncio

            from app.core.database import async_db_session
            from app.services.strix_source import StrixSourceService

            async def _queue():
                async with async_db_session() as session:
                    svc = StrixSourceService(session)
                    run = await svc.queue_source_scan(
                        source_repo_url=config["source_repo_url"],
                        source_ref=config.get("source_ref"),
                        budget_usd=config.get("budget_usd", 2.0),
                        hypothesis_hint=config.get("hypothesis_hint"),
                    )
                    return str(run.id)

            ref_id = asyncio.run(_queue())
            return ref_id, None

        if kind == "android_scan":
            import asyncio

            from app.core.database import async_db_session
            from app.services.android_run import AndroidRunService

            async def _queue():
                async with async_db_session() as session:
                    svc = AndroidRunService(session)
                    run = await svc.queue(
                        sha256=config["sha256"],
                        runtime=config.get("runtime", "stub"),
                        frida_scripts=config.get("frida_scripts") or [],
                        test_plan=config.get("test_plan"),
                    )
                    return str(run.id)

            ref_id = asyncio.run(_queue())
            return ref_id, None

        if kind == "doctor":
            # Runs inline — no ref to poll
            import asyncio

            from shared.services.intake.doctor import IntakeDoctor

            async def _run():
                return await IntakeDoctor().run(
                    intake_kind=config.get("intake_kind", "target.url"),
                    context={},
                )

            summary = asyncio.run(_run())
            step_result["output"] = (
                f"doctor worst={summary.worst} items={len(summary.items)}"
            )
            return None, None

        return None, f"unknown kind {kind!r}"
    except Exception as exc:  # noqa: BLE001
        logger.exception("playbook step dispatch failed")
        return None, str(exc)


def _poll_ref_state(kind: str, ref_id: str) -> tuple[str, str | None]:
    """Poll the ref row for terminal state. Returns (state, output_tail).

    state ∈ {queued, running, succeeded, failed}.
    """
    with get_sync_session() as session:
        if kind == "marketplace_install":
            from shared.models.marketplace import MarketplacePack

            row = (
                session.query(MarketplacePack)
                .filter(MarketplacePack.slug == ref_id)
                .first()
            )
            if row is None:
                return "failed", f"pack {ref_id} not found"
            s = row.state
            if s == "installed":
                return "succeeded", row.last_install_log
            if s == "failed":
                return "failed", row.last_error
            if s == "disabled":
                return "succeeded", "pack already disabled; skipped"
            return "running", None

        if kind == "strix_source":
            from shared.models.strix_run import StrixRun

            row = session.get(StrixRun, uuid.UUID(ref_id))
            if row is None:
                return "failed", "strix run row missing"
            s = row.state
            if s == "succeeded":
                return "succeeded", f"findings={row.findings_count or 0}"
            if s in ("failed", "budget_exhausted"):
                return "failed", row.last_error or s
            return "running", None

        if kind == "android_scan":
            from shared.models.android_run import AndroidRun

            row = session.get(AndroidRun, uuid.UUID(ref_id))
            if row is None:
                return "failed", "android run row missing"
            s = row.state
            if s == "succeeded":
                return "succeeded", (
                    f"findings={row.findings_count or 0} "
                    f"runtime={row.runtime}"
                )
            if s == "failed":
                return "failed", row.last_error
            return "running", None

    return "failed", f"unknown ref kind {kind!r}"


def _save_run(run_id: uuid.UUID, step_results: list, state: str | None = None,
              started: bool = False, finished: bool = False) -> None:
    """Short-lived sync session that writes the run row and returns.

    Holding a sync session across a MAX_STEP_WAIT_SEC poll loop would
    starve the sync connection pool and trip idle-in-transaction
    timeouts. We re-open the session per write instead.
    """
    from shared.models.playbook import PlaybookRun

    with get_sync_session() as session:
        run = session.get(PlaybookRun, run_id)
        if run is None:
            return
        if state is not None:
            run.state = state
        if started and run.started_at is None:
            run.started_at = _now()
        if finished:
            run.finished_at = _now()
        run.step_results_json = step_results
        run.updated_at = _now()
        session.add(run)
        session.commit()


def _load_run_header(run_id: uuid.UUID) -> tuple[list, str, str]:
    """Load (step_results, on_step_fail, current_state) for the run.

    Returns on_step_fail='abort' by default when the playbook row is
    missing (safer than silently continuing).
    """
    from shared.models.playbook import Playbook, PlaybookRun

    with get_sync_session() as session:
        run = session.get(PlaybookRun, run_id)
        if run is None:
            return [], "abort", "missing"
        book = session.get(Playbook, run.playbook_id)
        on_fail = book.on_step_fail if book else "abort"
        return list(run.step_results_json or []), on_fail, run.state


@shared_task(
    name="app.tasks.playbook.run_playbook", bind=True, max_retries=0
)
def run_playbook(self, run_id: str) -> dict:
    run_uuid = uuid.UUID(run_id)
    step_results, on_fail, current = _load_run_header(run_uuid)
    if current == "missing":
        return {"skipped": "run row missing", "run_id": run_id}
    if current in ("running", "succeeded", "failed", "aborted"):
        return {"skipped": f"already {current}", "run_id": run_id}

    # Flip to running
    _save_run(run_uuid, step_results, state="running", started=True)

    aggregate_state = "succeeded"

    for i, step in enumerate(step_results):
        step["state"] = "running"
        step["started_at"] = _now().isoformat()
        _save_run(run_uuid, step_results)

        ref_id, err = _dispatch_step(step)
        if err:
            step["state"] = "failed"
            step["output"] = err
            step["finished_at"] = _now().isoformat()
            aggregate_state = "failed"
        elif ref_id is None:
            # Inline step (doctor) already completed
            step["state"] = "succeeded"
            step["finished_at"] = _now().isoformat()
        else:
            step["ref_id"] = ref_id
            start = time.monotonic()
            final: tuple[str, str | None] = ("timeout", "poll limit exceeded")
            while time.monotonic() - start < MAX_STEP_WAIT_SEC:
                state, output = _poll_ref_state(step["kind"], ref_id)
                if state in ("succeeded", "failed"):
                    final = (state, output)
                    break
                time.sleep(POLL_INTERVAL_SEC)
            step["state"] = final[0]
            step["output"] = final[1]
            step["finished_at"] = _now().isoformat()
            if final[0] != "succeeded":
                aggregate_state = "failed"

        _save_run(run_uuid, step_results)

        if step["state"] in ("failed", "timeout") and on_fail == "abort":
            for later in step_results[i + 1 :]:
                later["state"] = "skipped"
                later["output"] = "aborted by prior step failure"
            aggregate_state = "aborted"
            break

    _save_run(run_uuid, step_results, state=aggregate_state, finished=True)

    return {
        "run_id": run_id,
        "state": aggregate_state,
        "steps": len(step_results),
    }
