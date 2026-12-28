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
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
    )


class MarketplaceService:
    def __init__(self, session: AsyncSession):
        self.session = session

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
