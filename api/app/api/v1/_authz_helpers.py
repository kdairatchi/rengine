"""Project-scoped authz helpers for the artifacts routes.

Pulled out of `artifacts.py` so the rules can be unit-tested without
booting FastAPI, Celery, or the SQLModel chain. Depends only on
fastapi.HTTPException + stdlib.

Rules follow `shared.services.project_access` conventions:
  - access is None      → superuser / EVERY_PROJECT
  - access is empty set → no project membership
  - access non-empty    → must contain the project_id in question
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status


def run_visible_to(
    *,
    run_project_id: uuid.UUID | None,
    access: frozenset[uuid.UUID] | None,
) -> bool:
    """Would this caller see this project-scoped run?

    - access is None → superuser; every run visible.
    - run_project_id is None → an unassigned run; only superuser
      sees it, so no caller can make a run globally readable by
      queueing with `project_id=None`.
    - otherwise → access must contain run_project_id.
    """
    if access is None:
        return True
    if run_project_id is None:
        return False
    return run_project_id in access


def assert_project_in_scope(
    *,
    project_id: uuid.UUID | None,
    access: frozenset[uuid.UUID] | None,
) -> None:
    """Raise HTTPException(404) when an explicit project_id fails
    the membership check. An unset project_id passes through for
    routes that allow omission; the route decides if required.

    404 (not 403) — same shape as `target.not_found` — so the
    endpoint is not an existence oracle.
    """
    if project_id is None:
        return
    if access is None:
        return
    if project_id not in access:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "reason": "project.not_found",
                "detail": (
                    "project_id does not resolve to a project this "
                    "user is a member of"
                ),
            },
        )
