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
            # Lazy — avoid pulling api/app into the worker image path
            from app.services.strix_source import StrixSourceService
            from app.database import get_sync_session as _

            # Strix source needs an async session; keep the sync task
            # short by using a brief asyncio.run block
            import asyncio

            async def _queue():
                # Ticket 45b: reuse the per-session async engine
                from app.core.database import async_sessionmaker

                async with async_sessionmaker() as session:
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
            from app.services.android_run import AndroidRunService

            import asyncio

            async def _queue():
                from app.core.database import async_sessionmaker

                async with async_sessionmaker() as session:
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


@shared_task(
    name="app.tasks.playbook.run_playbook", bind=True, max_retries=0
)
def run_playbook(self, run_id: str) -> dict:
    from shared.models.playbook import PlaybookRun

    with get_sync_session() as session:
        run = session.get(PlaybookRun, uuid.UUID(run_id))
        if run is None:
            return {"skipped": "run row missing", "run_id": run_id}
        if run.state in ("running", "succeeded", "failed", "aborted"):
            return {"skipped": f"already {run.state}", "run_id": run_id}

        run.state = "running"
        run.started_at = _now()
        run.updated_at = _now()
        session.add(run)
        session.commit()

        # Load the playbook to read on_step_fail
        from shared.models.playbook import Playbook

        book = session.get(Playbook, run.playbook_id)
        on_fail = (book.on_step_fail if book else "abort")

        step_results = list(run.step_results_json or [])
        aggregate_state = "succeeded"

        for i, step in enumerate(step_results):
            step["state"] = "running"
            step["started_at"] = _now().isoformat()
            run.step_results_json = step_results
            run.updated_at = _now()
            session.add(run)
            session.commit()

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
                # Poll
                start = time.monotonic()
                final = ("timeout", "poll limit exceeded")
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

            run.step_results_json = step_results
            run.updated_at = _now()
            session.add(run)
            session.commit()

            if (
                step["state"] in ("failed", "timeout")
                and on_fail == "abort"
            ):
                # Mark remaining steps aborted
                for later in step_results[i + 1 :]:
                    later["state"] = "skipped"
                    later["output"] = "aborted by prior step failure"
                aggregate_state = "aborted"
                break

        run.state = aggregate_state
        run.finished_at = _now()
        run.updated_at = _now()
        run.step_results_json = step_results
        session.add(run)
        session.commit()

        return {
            "run_id": run_id,
            "state": aggregate_state,
            "steps": len(step_results),
        }
