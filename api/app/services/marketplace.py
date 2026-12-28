"""Ticket 44a — MarketplaceService: list + get + lookup-by-slug."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.models.marketplace import MarketplacePack
from shared.logging import get_logger


logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class PackRead:
    id: uuid.UUID
    slug: str
    name: str
    kind: str
    state: str
    description: str
    source_url: str | None
    version: str | None
    refresh_cron: str | None
    refresh_interval_sec: int | None
    next_refresh_at: str | None
    installed_at: str | None
    last_refreshed_at: str | None
    last_error: str | None


def _to_read(row: MarketplacePack) -> PackRead:
    return PackRead(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        refresh_interval_sec=getattr(row, "refresh_interval_sec", None),
        next_refresh_at=(
            row.next_refresh_at.isoformat() if row.next_refresh_at else None
        ),
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
    )


class PackNotFound(Exception):
    pass


class PackStateTransitionError(Exception):
    pass


class MarketplaceService:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def mark_installing(self, slug: str) -> MarketplacePack:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        if row.state in ("installing", "refreshing"):
            raise PackStateTransitionError(
                f"pack {slug} already in-flight: {row.state}"
            )
        row.state = (
            "refreshing"
            if row.state in ("installed", "outdated")
            else "installing"
        )
        from shared.utils.datetime import utc_now

        row.updated_at = utc_now()
        row.last_error = None
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def mark_installed(self, slug: str, log_tail: str) -> None:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        now = utc_now()
        row.state = "installed"
        row.installed_at = now
        row.last_refreshed_at = now
        row.updated_at = now
        row.last_install_log = log_tail
        row.last_error = None
        self.session.add(row)
        await self.session.commit()

    async def mark_failed(
        self, slug: str, log_tail: str, error_tail: str | None
    ) -> None:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        row.state = "failed"
        row.updated_at = utc_now()
        row.last_install_log = log_tail
        row.last_error = (error_tail or log_tail)[-4000:]
        self.session.add(row)
        await self.session.commit()

    async def set_schedule(
        self, slug: str, interval_sec: int | None
    ) -> MarketplacePack:
        """Ticket 44c — set or clear the pack's refresh schedule.

        None clears the schedule; a positive int sets it + seeds
        next_refresh_at = now + interval so the next tick picks it up.
        """
        from datetime import timedelta
        from shared.utils.datetime import utc_now

        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)

        if interval_sec is None or interval_sec <= 0:
            row.refresh_interval_sec = None
            row.next_refresh_at = None
        else:
            row.refresh_interval_sec = max(60, min(interval_sec, 30 * 24 * 3600))
            row.next_refresh_at = utc_now() + timedelta(
                seconds=row.refresh_interval_sec
            )

        row.updated_at = utc_now()
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def set_disabled(self, slug: str, disabled: bool) -> MarketplacePack:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        if disabled:
            row.state = "disabled"
        else:
            # Re-enable: available if never installed, else installed
            row.state = "installed" if row.installed_at else "available"
        row.updated_at = utc_now()
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def list_packs(
        self,
        *,
        kind: str | None = None,
        state: str | None = None,
    ) -> list[PackRead]:
        q = select(MarketplacePack)
        if kind:
            q = q.where(MarketplacePack.kind == kind)
        if state:
            q = q.where(MarketplacePack.state == state)
        q = q.order_by(MarketplacePack.kind.asc(), MarketplacePack.name.asc())
        rows = (await self.session.execute(q)).scalars().all()
        return [_to_read(r) for r in rows]

    async def get_by_slug(self, slug: str) -> MarketplacePack | None:
        row = (
            await self.session.execute(
                select(MarketplacePack).where(MarketplacePack.slug == slug)
            )
        ).scalars().first()
        return row

    async def pack_state_by_slug(self, slug: str) -> str | None:
        """Doctor's single-shot lookup — just the state string, or None
        if the catalog hasn't been seeded."""
        row = await self.get_by_slug(slug)
        return row.state if row else None
