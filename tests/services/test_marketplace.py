"""Ticket 44a — marketplace model + service shape tests.

Full execute-path coverage lives in the VPS integration run.
Here we exercise the pure-data contracts: state transitions,
service list/filter/get-by-slug semantics using sqlite.
"""

from __future__ import annotations

import asyncio
import sys
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.marketplace", _HERE / "shared/models/marketplace.py")

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel, select  # noqa: E402

mp = sys.modules["shared.models.marketplace"]
MarketplacePack = mp.MarketplacePack
MarketplacePackKind = mp.MarketplacePackKind
MarketplacePackState = mp.MarketplacePackState


class Catalog(unittest.TestCase):
    def test_pack_kinds_cover_expected(self):
        kinds = {k.value for k in MarketplacePackKind}
        self.assertIn("docker_image", kinds)
        self.assertIn("binary", kinds)
        self.assertIn("frida_script", kinds)
        self.assertIn("wordlist", kinds)
        self.assertIn("template", kinds)
        self.assertIn("apk_sample", kinds)

    def test_pack_states_cover_lifecycle(self):
        states = {s.value for s in MarketplacePackState}
        for required in (
            "available",
            "installing",
            "installed",
            "outdated",
            "refreshing",
            "failed",
            "disabled",
        ):
            self.assertIn(required, states)


class ServiceShape(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    async def _engine(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(SQLModel.metadata.create_all)
        return engine

    def _seed(self, session, slug, kind, state="available"):
        row = MarketplacePack(
            slug=slug,
            name=slug.title(),
            kind=kind,
            state=state,
            description=f"Pack for {slug}",
        )
        session.add(row)
        return row

    def test_list_returns_all_sorted_by_kind_then_name(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                self._seed(session, "strix", "binary")
                self._seed(session, "redroid", "docker_image")
                self._seed(session, "nuclei", "binary")
                await session.commit()

                from app.services.marketplace import MarketplaceService
                svc = MarketplaceService(session)
                packs = await svc.list_packs()
                self.assertEqual(len(packs), 3)
                # Sorted kind asc, name asc → binary,Nuclei | binary,Strix | docker_image,Redroid
                self.assertEqual(
                    [p.slug for p in packs], ["nuclei", "strix", "redroid"]
                )

        # Lazy-load the service module so the test bootstrap carries it
        _load(
            "app.services.marketplace",
            _HERE / "api/app/services/marketplace.py",
        )
        self._run(_t())

    def test_filter_by_kind(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                self._seed(session, "strix", "binary")
                self._seed(session, "redroid", "docker_image")
                await session.commit()

                from app.services.marketplace import MarketplaceService
                svc = MarketplaceService(session)
                packs = await svc.list_packs(kind="binary")
                self.assertEqual([p.slug for p in packs], ["strix"])

        _load(
            "app.services.marketplace",
            _HERE / "api/app/services/marketplace.py",
        )
        self._run(_t())

    def test_pack_state_by_slug_returns_none_for_unknown(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                from app.services.marketplace import MarketplaceService
                svc = MarketplaceService(session)
                self.assertIsNone(await svc.pack_state_by_slug("not-a-pack"))

        _load(
            "app.services.marketplace",
            _HERE / "api/app/services/marketplace.py",
        )
        self._run(_t())

    def test_pack_state_by_slug_returns_state(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                self._seed(session, "strix", "binary", state="installed")
                await session.commit()
                from app.services.marketplace import MarketplaceService
                svc = MarketplaceService(session)
                self.assertEqual(
                    await svc.pack_state_by_slug("strix"), "installed"
                )

        _load(
            "app.services.marketplace",
            _HERE / "api/app/services/marketplace.py",
        )
        self._run(_t())


class DoctorReadsMarketplace(unittest.TestCase):
    """Verify the doctor check falls through cleanly when marketplace
    isn't seeded, and reads the marketplace state when it IS seeded."""

    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        _load(
            "shared.services.intake.doctor",
            _HERE / "shared/services/intake/doctor.py",
        )
        self.doctor_mod = sys.modules["shared.services.intake.doctor"]
        # Isolate the registry — keep only the check under test
        self._saved = dict(self.doctor_mod._REGISTRY)
        check = self.doctor_mod._REGISTRY.get("strix_binary_present")
        self.doctor_mod._REGISTRY.clear()
        if check:
            self.doctor_mod._REGISTRY["strix_binary_present"] = check

    def tearDown(self) -> None:
        self.doctor_mod._REGISTRY.clear()
        self.doctor_mod._REGISTRY.update(self._saved)
        self.loop.close()

    def test_installed_marketplace_pack_returns_ok(self):
        async def _t():
            engine = create_async_engine("sqlite+aiosqlite:///:memory:")
            async with engine.begin() as conn:
                await conn.run_sync(SQLModel.metadata.create_all)
            async with AsyncSession(engine, expire_on_commit=False) as session:
                session.add(
                    MarketplacePack(
                        slug="strix",
                        name="Strix",
                        kind="binary",
                        state="installed",
                        description="x",
                    )
                )
                await session.commit()

                _load(
                    "app.services.marketplace",
                    _HERE / "api/app/services/marketplace.py",
                )
                doctor = self.doctor_mod.IntakeDoctor()
                summary = await doctor.run(
                    "target.url", {"db_session": session}
                )
                # The check runs; it may OK or fall through if import fails
                item = next(
                    (r for r in summary.items if r.name == "strix_binary_present"),
                    None,
                )
                self.assertIsNotNone(item)
                self.assertEqual(item.status, "ok")
                self.assertIn("marketplace", item.detail)

        self.loop.run_until_complete(_t())


if __name__ == "__main__":
    unittest.main()
