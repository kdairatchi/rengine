"""Celery task — execute a queued StrixRun.

Wired from the API endpoint:

    run = await svc.queue(...)
    from shared.services.celery_dispatch import dispatch_strix_run
    dispatch_strix_run(run.id)
"""

from __future__ import annotations

import os
import uuid

from celery import shared_task

from app.database import get_sync_session
from app.services.strix_run import execute_run_sync
from shared.logging import get_logger

logger = get_logger(__name__)

# Override via env (fake-binary tests on the VPS, container-pinned path
# in prod). Defaults to the PATH-resolved strix.
_STRIX_BINARY = os.environ.get("STRIX_BINARY", "strix")


@shared_task(name="app.tasks.strix.run", bind=True, max_retries=1)
def run(self, run_id: str) -> dict:
    """Pick up one queued StrixRun → invoke Strix → write result."""
    with get_sync_session() as session:
        return execute_run_sync(
            session,
            uuid.UUID(run_id),
            strix_binary=_STRIX_BINARY,
        )
