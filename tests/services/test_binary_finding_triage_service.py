"""Ticket 38 — BinaryFindingTriage service tests."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import MinimalTarget, shared_artifact_modules  # noqa: E402

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel, select  # noqa: E402


_ = shared_artifact_modules()
_tri_mod = sys.modules["app.services.binary_finding_triage"]
BinaryFindingTriageService = _tri_mod.BinaryFindingTriageService
InvalidTriageState = _tri_mod.InvalidTriageState

_binary_mod = sys.modules["shared.models.binary"]
Binary = _binary_mod.Binary
BinaryTargetLink = _binary_mod.BinaryTargetLink
BinaryFindingTriage = _binary_mod.BinaryFindingTriage


async def _engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    return engine


class TriageService(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    async def _seed(self, session):
        t = MinimalTarget(id=uuid.uuid4(), name="t")
        session.add(t)
        await session.flush()
        b = Binary(
            sha256="deadbeef" * 8,
            kind="elf",
            arch="elf64",
            original_filename="x.elf",
            size_bytes=64,
            detector_confidence=0.9,
            detector_reasons=[],
        )
        session.add(b)
        await session.flush()
        session.add(
            BinaryTargetLink(binary_id=b.id, target_id=t.id, origin="test")
        )
        await session.commit()
        return b

    def test_set_triage_bad_state_rejected(self):
        async def _t():
            engine = await _engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                b = await self._seed(session)
                svc = BinaryFindingTriageService(session)
                with self.assertRaises(InvalidTriageState):
                    await svc.set_triage(
                        binary_id=b.id,
                        fingerprint="aaaa",
                        state="not-a-state",
                        notes=None,
                        decided_by=None,
                    )

        self._run(_t())

    def test_get_for_binary_returns_fingerprint_dict(self):
        """SQLite doesn't support ON CONFLICT so we seed the row
        directly and only test the read path."""
        async def _t():
            engine = await _engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                b = await self._seed(session)
                session.add(
                    BinaryFindingTriage(
                        binary_id=b.id,
                        fingerprint="aaaabbbbccccdddd",
                        state="confirmed",
                        notes="real bug",
                    )
                )
                session.add(
                    BinaryFindingTriage(
                        binary_id=b.id,
                        fingerprint="11112222",
                        state="false_positive",
                        notes=None,
                    )
                )
                await session.commit()
                res = await BinaryFindingTriageService(session).get_for_binary(b.id)
                self.assertEqual(set(res.keys()), {"aaaabbbbccccdddd", "11112222"})
                self.assertEqual(res["aaaabbbbccccdddd"].state, "confirmed")
                self.assertEqual(res["aaaabbbbccccdddd"].notes, "real bug")
                self.assertEqual(res["11112222"].state, "false_positive")

        self._run(_t())

    def test_suppressed_fingerprints_picks_up_suppressed_only(self):
        async def _t():
            engine = await _engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                b = await self._seed(session)
                for fp, state in [
                    ("aaaa", "confirmed"),
                    ("bbbb", "false_positive"),
                    ("cccc", "accepted"),
                    ("dddd", "open"),
                ]:
                    session.add(
                        BinaryFindingTriage(
                            binary_id=b.id, fingerprint=fp, state=state
                        )
                    )
                await session.commit()
                sup = await BinaryFindingTriageService(
                    session
                ).suppressed_fingerprints_for_binaries([b.id])
                self.assertEqual(
                    {fp for (_, fp) in sup}, {"bbbb", "cccc"}
                )

        self._run(_t())


if __name__ == "__main__":
    unittest.main()
