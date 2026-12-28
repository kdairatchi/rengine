"""Artifact-pipeline background tasks.

Today: the janitor for the registry preview scratch store. Preview blobs
written through api/app/api/v1/artifacts.py::preview_registry live under
shared.services.package_registry.PREVIEW_SCRATCH_ROOT and expire on the
ScratchStore's internal TTL — but nothing calls `purge_expired` on a
timer, so expired blobs accumulated until a pod restart. This beat task
closes that leak.
"""

from __future__ import annotations

from celery import shared_task

from shared.logging import get_logger
from shared.services.package_registry import (
    PREVIEW_SCRATCH_ROOT,
    ScratchStore,
)

logger = get_logger(__name__)


@shared_task(name="app.tasks.artifact.purge_preview_scratch")
def purge_preview_scratch() -> int:
    """Drop every expired preview-scratch blob + its metadata row."""
    store = ScratchStore(PREVIEW_SCRATCH_ROOT)
    removed = store.purge_expired()
    if removed:
        logger.info("purged %d expired preview-scratch blobs", removed)
    return removed
