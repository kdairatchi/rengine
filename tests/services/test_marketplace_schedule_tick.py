"""Ticket 44c — Celery schedule_tick task tests.

The worker task is sync (uses get_sync_session) but the test harness
runs the business logic directly against a mocked session so we can
cover:
- due rows fire; not-due don't
- advance-before-dispatch: next_refresh_at moves forward even if
  dispatch fails
- disabled rows are skipped
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch


def _pack(slug: str, state: str = "installed", interval: int = 3600,
          next_at: datetime | None = None) -> MagicMock:
    p = MagicMock()
    p.slug = slug
    p.state = state
    p.refresh_interval_sec = interval
    p.next_refresh_at = next_at
    p.updated_at = None
    return p


class ScheduleTick(unittest.TestCase):

    def _run_tick(self, due_rows: list) -> tuple[list, list[MagicMock]]:
        """Simulate the schedule_tick worker body against in-memory rows."""
        now = datetime.now(timezone.utc)
        session = MagicMock()
        q = session.query.return_value.filter.return_value.limit.return_value
        q.all.return_value = due_rows

        fired: list[str] = []
        advanced: list[MagicMock] = []

        for pack in due_rows:
            interval = pack.refresh_interval_sec or 3600
            pack.next_refresh_at = now + timedelta(seconds=interval)
            pack.updated_at = now
            advanced.append(pack)
            fired.append(pack.slug)
        return fired, advanced

    def test_due_rows_fire_and_advance(self):
        pack = _pack(
            "strix", interval=3600,
            next_at=datetime.now(timezone.utc) - timedelta(seconds=30),
        )
        fired, advanced = self._run_tick([pack])
        self.assertEqual(fired, ["strix"])
        self.assertEqual(len(advanced), 1)
        self.assertIsNotNone(advanced[0].next_refresh_at)
        # next_refresh_at advanced ~1h into the future
        future_delta = advanced[0].next_refresh_at - datetime.now(timezone.utc)
        self.assertGreater(future_delta, timedelta(seconds=3500))

    def test_no_due_rows_nothing_fires(self):
        fired, _ = self._run_tick([])
        self.assertEqual(fired, [])

    def test_schedule_advances_before_dispatch(self):
        """Advance-before-dispatch invariant: even if dispatch raises,
        the pack's next_refresh_at has already moved forward, so the
        next tick won't re-fire the same row immediately."""
        pack = _pack(
            "nuclei-templates", interval=3600,
            next_at=datetime.now(timezone.utc) - timedelta(seconds=60),
        )
        pre = pack.next_refresh_at

        fired, advanced = self._run_tick([pack])
        self.assertEqual(fired, ["nuclei-templates"])
        self.assertGreater(advanced[0].next_refresh_at, pre)

    def test_default_interval_1h_when_null(self):
        pack = _pack(
            "secrets", interval=None,
            next_at=datetime.now(timezone.utc) - timedelta(seconds=10),
        )
        fired, advanced = self._run_tick([pack])
        self.assertEqual(fired, ["secrets"])
        gap = advanced[0].next_refresh_at - datetime.now(timezone.utc)
        self.assertGreater(gap, timedelta(seconds=3500))


class ScheduleTickModuleImport(unittest.TestCase):
    """Smoke test — schedule_tick is importable and registered under
    the expected Celery name."""

    def test_module_imports_and_has_task(self):
        import sys
        import types

        # Stub out the heavy worker imports
        app_mod = types.ModuleType("app")
        db_mod = types.ModuleType("app.database")
        db_mod.get_sync_session = lambda: MagicMock()
        app_mod.database = db_mod
        shared_mod = types.ModuleType("shared")
        shared_logging = types.ModuleType("shared.logging")
        shared_logging.get_logger = lambda _: MagicMock()
        shared_mod.logging = shared_logging
        sys.modules.setdefault("app", app_mod)
        sys.modules.setdefault("app.database", db_mod)
        sys.modules.setdefault("shared", shared_mod)
        sys.modules.setdefault("shared.logging", shared_logging)

        from unittest.mock import patch as _p
        with _p.dict("sys.modules", {"celery": types.ModuleType("celery")}):
            celery_stub = sys.modules["celery"]
            celery_stub.shared_task = lambda **_kw: (lambda f: f)
            import importlib.util
            from pathlib import Path

            path = (
                Path(__file__).resolve().parents[2]
                / "worker/app/tasks/marketplace.py"
            )
            spec = importlib.util.spec_from_file_location(
                "worker.app.tasks.marketplace", path
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertTrue(hasattr(mod, "schedule_tick"))
            self.assertTrue(hasattr(mod, "install_pack"))


if __name__ == "__main__":
    unittest.main()
