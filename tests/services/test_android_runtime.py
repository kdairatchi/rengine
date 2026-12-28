"""Ticket 42 — AndroidRun lifecycle + build_adapter gating.

There is no stub runtime; this module verifies that:
  - build_adapter("redroid") returns the real redroid adapter
  - unknown or disabled runtimes raise NotImplementedError rather
    than silently returning fabricated results
  - the AndroidRun SQLModel defaults to the real runtime and
    moves through the queued → running → succeeded lifecycle
    cleanly.

Full execute-path coverage lives in the VPS integration run — the
sync execute path pulls `shared.services.artifact_ingest` which the
local bootstrap stubs out.
"""

from __future__ import annotations

import asyncio
import sys
import unittest
import uuid

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.android_run", _HERE / "shared/models/android_run.py")
_load(
    "shared.services.android_runtime.adapter",
    _HERE / "shared/services/android_runtime/adapter.py",
)

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

AndroidRun = sys.modules["shared.models.android_run"].AndroidRun
AndroidRunState = sys.modules["shared.models.android_run"].AndroidRunState
AndroidRuntime = sys.modules["shared.models.android_run"].AndroidRuntime
adapter_mod = sys.modules["shared.services.android_runtime.adapter"]
build_adapter = adapter_mod.build_adapter


class BuildAdapter(unittest.TestCase):
    def test_build_adapter_returns_redroid(self):
        a = build_adapter("redroid")
        self.assertEqual(a.name, "redroid")

    def test_build_adapter_raises_for_mobsf_until_implemented(self):
        with self.assertRaises(NotImplementedError):
            build_adapter("mobsf")

    def test_build_adapter_raises_for_stub(self):
        """Regression: stub runtime was removed. Any caller still
        passing 'stub' must see a clear NotImplementedError, not a
        silent fallback to pretend findings."""
        with self.assertRaises(NotImplementedError):
            build_adapter("stub")

    def test_build_adapter_raises_for_unknown(self):
        with self.assertRaises(NotImplementedError):
            build_adapter("nonsense")


class AndroidRunLifecycle(unittest.TestCase):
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

    def test_queue_defaults_to_redroid_queued(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                row = AndroidRun(binary_id=uuid.uuid4())
                session.add(row)
                await session.commit()
                await session.refresh(row)
                self.assertEqual(row.state, AndroidRunState.QUEUED.value)
                self.assertEqual(row.runtime, AndroidRuntime.REDROID.value)
                self.assertEqual(row.frida_scripts, [])

        self._run(_t())

    def test_state_transitions_run_to_succeeded(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                row = AndroidRun(
                    binary_id=uuid.uuid4(),
                    frida_scripts=["a.js", "b.js"],
                    test_plan="login + deep-link",
                )
                session.add(row)
                await session.commit()

                row.state = AndroidRunState.RUNNING.value
                session.add(row)
                await session.commit()

                row.state = AndroidRunState.SUCCEEDED.value
                row.exit_code = 0
                row.result_json = {
                    "findings": [
                        {
                            "title": "cleartext http observed",
                            "severity": "medium",
                            "category": "network.cleartext",
                        }
                    ]
                }
                session.add(row)
                await session.commit()

                got = await session.get(AndroidRun, row.id)
                self.assertEqual(got.state, AndroidRunState.SUCCEEDED.value)
                self.assertEqual(got.frida_scripts, ["a.js", "b.js"])
                self.assertEqual(
                    got.result_json["findings"][0]["title"],
                    "cleartext http observed",
                )

        self._run(_t())


if __name__ == "__main__":
    unittest.main()
