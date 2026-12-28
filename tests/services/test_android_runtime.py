"""Ticket 42 — Android runtime adapter + AndroidRun lifecycle tests.

Covers the StubRuntime adapter (what v1 ships) and the queue/get DB
lifecycle. Full execute-path coverage lives in the VPS integration
run — the sync execute path pulls `shared.services.artifact_ingest`
which the local bootstrap stubs out.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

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
adapter_mod = sys.modules["shared.services.android_runtime.adapter"]
AndroidFinding = adapter_mod.AndroidFinding
StubRuntime = adapter_mod.StubRuntime
build_adapter = adapter_mod.build_adapter


class StubAdapter(unittest.TestCase):
    def test_stub_produces_meta_finding_with_apk_size(self):
        async def _t():
            with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
                f.write(b"PK\x03\x04" + b"\x00" * 1024)
                f.flush()
                p = Path(f.name)

            try:
                runtime = StubRuntime()
                result = await runtime.run(
                    run_id="r1",
                    binary_id="b1",
                    apk_path=p,
                    frida_scripts=["intercept_crypto.js", "trace_ipc.js"],
                    test_plan="exercise login + deep link",
                )

                self.assertEqual(result.exit_code, 0)
                self.assertEqual(result.runtime, "stub")
                self.assertEqual(len(result.findings), 1)
                f0 = result.findings[0]
                self.assertEqual(f0.category, "meta.stub")
                self.assertTrue(f0.title.startswith("[STUB]"))
                self.assertEqual(f0.evidence["apk_size_bytes"], 1028)
                self.assertEqual(f0.evidence["frida_scripts_count"], 2)
                self.assertGreater(f0.evidence["test_plan_bytes"], 0)
            finally:
                p.unlink(missing_ok=True)

        asyncio.new_event_loop().run_until_complete(_t())

    def test_stub_handles_missing_apk_gracefully(self):
        async def _t():
            runtime = StubRuntime()
            result = await runtime.run(
                run_id="r1",
                binary_id="b1",
                apk_path=Path("/nonexistent/foo.apk"),
                frida_scripts=[],
                test_plan=None,
            )
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.findings[0].evidence["apk_size_bytes"], -1)

        asyncio.new_event_loop().run_until_complete(_t())


class BuildAdapter(unittest.TestCase):
    def test_build_adapter_returns_stub(self):
        a = build_adapter("stub")
        self.assertIsInstance(a, StubRuntime)

    def test_build_adapter_returns_redroid(self):
        # 42b: redroid implemented (feature-gated via REDROID_ENABLED)
        a = build_adapter("redroid")
        self.assertEqual(a.name, "redroid")

    def test_build_adapter_raises_for_mobsf_v3(self):
        with self.assertRaises(NotImplementedError):
            build_adapter("mobsf")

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

    def test_queue_defaults_to_stub_queued(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                row = AndroidRun(binary_id=uuid.uuid4())
                session.add(row)
                await session.commit()
                await session.refresh(row)
                self.assertEqual(row.state, AndroidRunState.QUEUED.value)
                self.assertEqual(row.runtime, "stub")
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
                    "findings": [{"title": "[STUB] ok"}]
                }
                session.add(row)
                await session.commit()

                got = await session.get(AndroidRun, row.id)
                self.assertEqual(got.state, AndroidRunState.SUCCEEDED.value)
                self.assertEqual(got.frida_scripts, ["a.js", "b.js"])
                self.assertEqual(
                    got.result_json["findings"][0]["title"], "[STUB] ok"
                )

        self._run(_t())


if __name__ == "__main__":
    unittest.main()
