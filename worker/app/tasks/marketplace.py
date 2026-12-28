"""Celery task — install a marketplace pack.

Runs the pack's install_recipe under a hard timeout, flips state,
captures the output tail. Idempotent at the row level: a pack
already in `installing` / `refreshing` is skipped.
"""

from __future__ import annotations

import asyncio

from celery import shared_task

from app.database import get_sync_session
from shared.logging import get_logger

logger = get_logger(__name__)


@shared_task(name="app.tasks.marketplace.install_pack", bind=True, max_retries=0)
def install_pack(self, slug: str) -> dict:
    """Install the pack identified by slug.

    State machine:
        available|failed    → installing   → installed|failed
        installed|outdated  → refreshing   → installed|failed

    Everything else is a no-op (already in-flight, or disabled by
    operator — operator must re-enable first).
    """
    from pathlib import Path
    from shared.models.marketplace import MarketplacePack
    from shared.services.marketplace import run_install_recipe
    from shared.utils.datetime import utc_now
    from shared.definitions.retention import MEDIA_ROOT

    with get_sync_session() as session:
        pack = (
            session.query(MarketplacePack)
            .filter(MarketplacePack.slug == slug)
            .first()
        )
        if pack is None:
            return {"skipped": "pack not found", "slug": slug}
        if pack.state in ("installing", "refreshing"):
            return {"skipped": f"already {pack.state}", "slug": slug}
        if pack.state == "disabled":
            return {"skipped": "disabled by operator", "slug": slug}

        # Transition: idempotent even if API already set installing
        going_to = (
            "refreshing"
            if pack.state in ("installed", "outdated")
            else "installing"
        )
        pack.state = going_to
        pack.updated_at = utc_now()
        pack.last_error = None
        session.add(pack)
        session.commit()

        result = asyncio.run(
            run_install_recipe(
                recipe=pack.install_recipe or "",
                slug=pack.slug,
                timeout_sec=pack.install_timeout_sec or 300,
                media_root=MEDIA_ROOT,
            )
        )

        now = utc_now()
        if result.exit_code == 0:
            pack.state = "installed"
            pack.installed_at = now
            pack.last_refreshed_at = now
            pack.updated_at = now
            pack.last_install_log = result.log
            pack.last_error = None
        else:
            pack.state = "failed"
            pack.updated_at = now
            pack.last_install_log = result.log
            pack.last_error = (
                (result.error or result.log)[-4000:]
                if (result.error or result.log)
                else f"exit code {result.exit_code}"
            )

        session.add(pack)
        session.commit()

        return {
            "slug": slug,
            "state": pack.state,
            "exit_code": result.exit_code,
            "log_bytes": len(result.log),
        }
