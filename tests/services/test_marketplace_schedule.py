"""Ticket 44c — marketplace schedule tests.

Covers MarketplaceService.set_schedule contract:
- None / <= 0 clears the schedule
- Positive interval clamps to [60, 30d] and seeds next_refresh_at
- PackNotFound on unknown slug
"""

from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timedelta, timezone

from tests.services._fixtures import _HERE, _load

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.marketplace", _HERE / "shared/models/marketplace.py")
_load("app.services.marketplace", _HERE / "api/app/services/marketplace.py")

import sys  # noqa: E402

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

mp = sys.modules["shared.models.marketplace"]
svc_mod = sys.modules["app.services.marketplace"]
MarketplacePack = mp.MarketplacePack
MarketplaceService = svc_mod.MarketplaceService
PackNotFound = svc_mod.PackNotFound


class Schedule(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()

    async def _engine(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(SQLModel.metadata.create_all)
        return engine

    def _run(self, c):
        return self.loop.run_until_complete(c)

    def _seed(self, session, slug="strix"):
        row = MarketplacePack(
            slug=slug, name=slug, kind="binary",
            description="x",
        )
        session.add(row)
        return row

    def test_positive_interval_seeds_next_refresh(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                self._seed(s)
                await s.commit()
                svc = MarketplaceService(s)
                before = datetime.now(timezone.utc)
                row = await svc.set_schedule("strix", 3600)
                self.assertEqual(row.refresh_interval_sec, 3600)
                self.assertIsNotNone(row.next_refresh_at)
                # next_refresh_at should be ~1h in the future
                delta = row.next_refresh_at - before
                self.assertGreater(delta, timedelta(seconds=3500))
                self.assertLess(delta, timedelta(seconds=3700))

        self._run(t())

    def test_none_clears_schedule(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                row = self._seed(s)
                await s.commit()
                svc = MarketplaceService(s)
                await svc.set_schedule("strix", 3600)
                cleared = await svc.set_schedule("strix", None)
                self.assertIsNone(cleared.refresh_interval_sec)
                self.assertIsNone(cleared.next_refresh_at)

        self._run(t())

    def test_zero_or_negative_clears(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                self._seed(s)
                await s.commit()
                svc = MarketplaceService(s)
                row0 = await svc.set_schedule("strix", 0)
                self.assertIsNone(row0.refresh_interval_sec)
                row_neg = await svc.set_schedule("strix", -5)
                self.assertIsNone(row_neg.refresh_interval_sec)

        self._run(t())

    def test_interval_clamped_to_minimum_60s(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                self._seed(s)
                await s.commit()
                svc = MarketplaceService(s)
                row = await svc.set_schedule("strix", 10)
                # 10 < 60 → clamped up to 60
                self.assertEqual(row.refresh_interval_sec, 60)

        self._run(t())

    def test_interval_clamped_to_30_days_max(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                self._seed(s)
                await s.commit()
                svc = MarketplaceService(s)
                # 90 days → should clamp down
                row = await svc.set_schedule("strix", 90 * 24 * 3600)
                self.assertEqual(row.refresh_interval_sec, 30 * 24 * 3600)

        self._run(t())

    def test_unknown_slug_raises(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = MarketplaceService(s)
                with self.assertRaises(PackNotFound):
                    await svc.set_schedule("does-not-exist", 3600)

        self._run(t())


if __name__ == "__main__":
    unittest.main()
