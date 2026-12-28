"""Ticket 43 — intake-side cleanup + doctor.

Fires on every Target and Binary ingest. Two orthogonal passes:
- doctor: quick health checks on the prerequisites the new row needs
- cleanup: background sweep of stale state (workspaces, orphan blobs)

Non-fatal: a broken check NEVER refuses the ingest. The ingest
response carries the doctor summary so the operator sees it at the
intake moment instead of at first-scan time.
"""

from shared.services.intake.doctor import (
    IntakeCheckResult,
    IntakeCheckStatus,
    IntakeDoctor,
    IntakeDoctorSummary,
    register_check,
)
from shared.services.intake.cleanup import IntakeCleanup, CleanupResult


__all__ = [
    "CleanupResult",
    "IntakeCheckResult",
    "IntakeCheckStatus",
    "IntakeCleanup",
    "IntakeDoctor",
    "IntakeDoctorSummary",
    "register_check",
]
