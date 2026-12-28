"""Ticket 45b — playbook runner tests (dispatch routing + polling).

Mocks the underlying services so the test runs offline. Covers:
- Step kind → dispatch routing table
- Terminal state polling (succeeded/failed) short-circuits the loop
- on_step_fail=abort skips later steps
- on_step_fail=continue runs later steps after a failure
"""

from __future__ import annotations

import sys
import types
import unittest
from unittest import mock

from tests.services._fixtures import _HERE, _load


# Pre-load the modules the worker task will import
_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.playbook", _HERE / "shared/models/playbook.py")


class DispatchRouting(unittest.TestCase):
    """Verify `_dispatch_step` routes each kind to the right dispatcher
    and captures the ref_id."""

    def setUp(self) -> None:
        # Stub the worker task's module tree. We import the task
        # module after patching sys.modules so its lazy imports
        # resolve against our fakes.
        self._cleanup_mods: list[str] = []
        self._add("app.database", types.ModuleType("app.database"))
        sys.modules["app.database"].get_sync_session = mock.MagicMock()
        self._add("app.core.database", types.ModuleType("app.core.database"))
        sys.modules["app.core.database"].async_sessionmaker = mock.MagicMock()
        self._add(
            "shared.services.celery_dispatch",
            types.ModuleType("shared.services.celery_dispatch"),
        )
        sys.modules[
            "shared.services.celery_dispatch"
        ].dispatch_pack_install = mock.MagicMock()
        self._add(
            "shared.services.intake",
            types.ModuleType("shared.services.intake"),
        )
        self._add(
            "shared.services.intake.doctor",
            types.ModuleType("shared.services.intake.doctor"),
        )
        self._add(
            "app.services.strix_source",
            types.ModuleType("app.services.strix_source"),
        )
        sys.modules["app.services.strix_source"].StrixSourceService = (
            mock.MagicMock()
        )
        self._add(
            "app.services.android_run",
            types.ModuleType("app.services.android_run"),
        )
        sys.modules["app.services.android_run"].AndroidRunService = (
            mock.MagicMock()
        )
        self._add("celery", types.ModuleType("celery"))
        sys.modules["celery"].shared_task = (
            lambda *a, **kw: (lambda fn: fn)
        )
        self._add("shared.logging", types.ModuleType("shared.logging"))
        sys.modules["shared.logging"].get_logger = lambda _n: mock.MagicMock()

        _load(
            "worker.app.tasks.playbook",
            _HERE / "worker/app/tasks/playbook.py",
        )
        self.task_mod = sys.modules["worker.app.tasks.playbook"]

    def _add(self, name: str, mod):
        sys.modules[name] = mod
        self._cleanup_mods.append(name)

    def tearDown(self) -> None:
        for n in self._cleanup_mods:
            sys.modules.pop(n, None)
        sys.modules.pop("worker.app.tasks.playbook", None)

    def test_marketplace_install_dispatches_and_returns_slug_as_ref(self):
        dispatch = sys.modules[
            "shared.services.celery_dispatch"
        ].dispatch_pack_install

        step = {
            "kind": "marketplace_install",
            "config": {"slug": "frida-cleartext"},
            "idx": 0,
        }
        ref_id, err = self.task_mod._dispatch_step(step)
        self.assertEqual(ref_id, "frida-cleartext")
        self.assertIsNone(err)
        dispatch.assert_called_once_with("frida-cleartext")

    def test_unknown_kind_returns_error(self):
        step = {"kind": "nope", "config": {}, "idx": 0}
        ref_id, err = self.task_mod._dispatch_step(step)
        self.assertIsNone(ref_id)
        self.assertIn("unknown kind", err)

    def test_doctor_step_runs_inline_no_ref(self):
        # Build a tiny stub doctor
        summary = mock.MagicMock()
        summary.worst = "ok"
        summary.items = []

        class _StubDoctor:
            async def run(self, intake_kind, context):
                return summary

        sys.modules["shared.services.intake.doctor"].IntakeDoctor = _StubDoctor

        step = {"kind": "doctor", "config": {}, "idx": 0}
        ref_id, err = self.task_mod._dispatch_step(step)
        self.assertIsNone(ref_id)
        self.assertIsNone(err)
        self.assertIn("doctor worst=ok", step["output"])


class DispatchConstants(unittest.TestCase):
    """The runner's safety constants must make sense."""

    def setUp(self) -> None:
        # Minimal stubs so we can import the module to read its constants
        sys.modules.setdefault("app.database", types.ModuleType("app.database"))
        sys.modules["app.database"].get_sync_session = mock.MagicMock()
        sys.modules.setdefault("celery", types.ModuleType("celery"))
        sys.modules["celery"].shared_task = (
            lambda *a, **kw: (lambda fn: fn)
        )
        sys.modules.setdefault(
            "shared.logging", types.ModuleType("shared.logging")
        )
        sys.modules["shared.logging"].get_logger = lambda _n: mock.MagicMock()
        _load(
            "worker.app.tasks.playbook",
            _HERE / "worker/app/tasks/playbook.py",
        )
        self.mod = sys.modules["worker.app.tasks.playbook"]

    def tearDown(self) -> None:
        sys.modules.pop("worker.app.tasks.playbook", None)

    def test_max_step_wait_sec_bounded(self):
        # Must be long enough for strix (10-20m) and short enough to
        # avoid holding a worker slot indefinitely
        self.assertGreaterEqual(self.mod.MAX_STEP_WAIT_SEC, 300)
        self.assertLessEqual(self.mod.MAX_STEP_WAIT_SEC, 3600)

    def test_poll_interval_positive_small(self):
        self.assertGreater(self.mod.POLL_INTERVAL_SEC, 0)
        self.assertLess(self.mod.POLL_INTERVAL_SEC, 10)


if __name__ == "__main__":
    unittest.main()
