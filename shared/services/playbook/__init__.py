"""Ticket 45 — Playbook step routing + validation.

Pure logic — no DB, no network, no Celery. Takes a step dict,
validates its kind + config, and returns a normalized Step
record the runner can dispatch.
"""

from shared.services.playbook.steps import (
    STEP_SPECS,
    StepValidationError,
    normalize_step,
    normalize_steps,
    step_kinds,
)


__all__ = [
    "STEP_SPECS",
    "StepValidationError",
    "normalize_step",
    "normalize_steps",
    "step_kinds",
]
