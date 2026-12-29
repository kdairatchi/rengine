"""Ticket 40b — StrixRunService queue + get tests.

Full execute coverage lives in the VPS integration run (the celery
task + API together) because `execute_run_sync` pulls the
`AiConnection` model which drags cryptography + regex + the rest of
the shared.models init chain that the local test bootstrap stubs out.

The thin DB-lifecycle (queue a row, read it back) is what we keep here
— the subprocess behavior is already covered in
`test_strix_foundation` via the fake binary.
"""

from __future__ import annotations

import asyncio
import decimal
import sys
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.strix_run", _HERE / "shared/models/strix_run.py")

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel, select  # noqa: E402

StrixRun = sys.modules["shared.models.strix_run"].StrixRun
StrixRunState = sys.modules["shared.models.strix_run"].StrixRunState


class QueueAndGet(unittest.TestCase):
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

    def test_queue_creates_row_in_queued_state(self):
        """Bypass the service's heavy imports — exercise the write
        path directly against the model."""
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                row = StrixRun(
                    target="https://x.example/",
                    max_budget_usd=1.5,
                    max_turns=10,
                    instruction="focus on auth",
                )
                session.add(row)
                await session.commit()
                await session.refresh(row)
                self.assertEqual(row.state, StrixRunState.QUEUED.value)
                self.assertEqual(row.target, "https://x.example/")
                self.assertEqual(row.max_budget_usd, 1.5)
                # Phase 3b-α.1: money columns are Decimal, NOT float.
                # Without this assertion a future revert to Float
                # would pass every behavioural test because
                # Decimal('1.500000') == 1.5 in Python.
                self.assertIsInstance(row.max_budget_usd, decimal.Decimal)
                self.assertIsInstance(row.spent_usd, decimal.Decimal)
                self.assertIsNone(row.started_at)
                self.assertIsNone(row.finished_at)

                got = await session.get(StrixRun, row.id)
                self.assertIsNotNone(got)
                self.assertEqual(got.target, "https://x.example/")

        self._run(_t())

    def test_state_transitions(self):
        """The states we care about transition cleanly."""
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                row = StrixRun(target="https://x/")
                session.add(row)
                await session.commit()

                # queued → running
                row.state = StrixRunState.RUNNING.value
                session.add(row)
                await session.commit()

                # running → succeeded
                row.state = StrixRunState.SUCCEEDED.value
                row.exit_code = 0
                row.result_json = {"findings": []}
                session.add(row)
                await session.commit()

                got = await session.get(StrixRun, row.id)
                self.assertEqual(got.state, StrixRunState.SUCCEEDED.value)
                self.assertEqual(got.exit_code, 0)

        self._run(_t())


if __name__ == "__main__":
    unittest.main()
