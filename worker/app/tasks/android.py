"""Celery task — execute a queued AndroidRun."""

from __future__ import annotations

import uuid

from celery import shared_task

from app.database import get_sync_session
from app.services.android_run import execute_run_sync
from shared.logging import get_logger

logger = get_logger(__name__)


@shared_task(name="app.tasks.android.run", bind=True, max_retries=1)
def run(self, run_id: str) -> dict:
    with get_sync_session() as session:
        return execute_run_sync(session, uuid.UUID(run_id))
