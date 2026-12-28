"""Ticket 44b — pack install execution.

Pure install-recipe runner, separate from the FastAPI service so it
can be called from the Celery worker without importing api/app.
"""

from shared.services.marketplace.installer import (
    InstallResult,
    run_install_recipe,
)


__all__ = ["InstallResult", "run_install_recipe"]
