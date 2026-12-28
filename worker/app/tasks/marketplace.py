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


@shared_task(name="app.tasks.marketplace.schedule_tick", bind=True)
def schedule_tick(self) -> dict:
    """Ticket 44c — fire due refreshes.

    Scans marketplace_packs for rows where next_refresh_at <= now.
    For each: advances next_refresh_at by refresh_interval_sec AND
    dispatches install_pack(slug). The dispatched task's own idempotency
    (skip when `installing`/`refreshing`) prevents double-fires if the
    tick runs before the previous install finishes.
    """
    from datetime import datetime, timedelta, timezone
    from shared.models.marketplace import MarketplacePack
    from shared.services.celery_dispatch import dispatch_pack_install

    now = datetime.now(timezone.utc)
    fired: list[str] = []

    with get_sync_session() as session:
        due = (
            session.query(MarketplacePack)
            .filter(
                MarketplacePack.next_refresh_at.is_not(None),
                MarketplacePack.next_refresh_at <= now,
                MarketplacePack.state != "disabled",
            )
            .limit(50)
            .all()
        )
        for pack in due:
            # Advance the schedule *before* dispatching so a repeated
            # tick during the install doesn't double-queue.
            interval = pack.refresh_interval_sec or 3600
            pack.next_refresh_at = now + timedelta(seconds=interval)
            pack.updated_at = now
            session.add(pack)
            fired.append(pack.slug)
        session.commit()

    for slug in fired:
        try:
            dispatch_pack_install(slug)
        except Exception as exc:  # noqa: BLE001
            logger.warning("schedule_tick: dispatch %s failed: %s", slug, exc)

    return {"fired": fired, "count": len(fired)}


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

        # Auto-sync downstream manifests for TEMPLATE_SOURCE packs.
        # The recipe just placed catalog files on disk; now scan them
        # and upsert child DOCKER_IMAGE rows. Nuclei-style:
        #   install_pack(source)  →  pull catalog  →  auto-register children
        # Failure here is logged, NOT fatal — the source install
        # already succeeded; a bad manifest in the catalog is a
        # content issue the operator sees in last_install_log.
        child_sync_summary = None
        from shared.models.marketplace import MarketplacePackKind as _MPK
        if result.exit_code == 0 and pack.kind == _MPK.TEMPLATE_SOURCE.value:
            try:
                from pathlib import Path
                # Dispatcher reads source_pack.metadata_json.source_format
                # and routes to the matching sync (container-manifests or
                # fabric-patterns). Defaults to container-manifests so every
                # pre-existing source keeps working unchanged.
                from shared.services.marketplace.source_sync import (
                    sync_source_sync,
                )

                cache_dir = (
                    Path(MEDIA_ROOT) / "marketplace_cache" / pack.slug
                )
                report = sync_source_sync(
                    session, source_pack=pack, cache_dir=cache_dir
                )
                child_sync_summary = {
                    "added": len(report.added),
                    "updated": len(report.updated),
                    "unchanged": len(report.unchanged),
                    "outdated": len(report.outdated),
                    "skipped": len(report.skipped),
                }
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "install_pack: TEMPLATE_SOURCE %s child sync failed: %s",
                    slug,
                    exc,
                )

        return {
            "slug": slug,
            "state": pack.state,
            "exit_code": result.exit_code,
            "log_bytes": len(result.log),
            "child_sync": child_sync_summary,
        }
