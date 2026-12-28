"""Ticket 43 — intake doctor + cleanup tests."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")

# Load intake package manually (it imports shared.logging only).
_load(
    "shared.services.intake.doctor",
    _HERE / "shared/services/intake/doctor.py",
)
_load(
    "shared.services.intake.cleanup",
    _HERE / "shared/services/intake/cleanup.py",
)

doctor_mod = sys.modules["shared.services.intake.doctor"]
cleanup_mod = sys.modules["shared.services.intake.cleanup"]


IntakeDoctor = doctor_mod.IntakeDoctor
IntakeCheckResult = doctor_mod.IntakeCheckResult
IntakeCheckStatus = doctor_mod.IntakeCheckStatus
register_check = doctor_mod.register_check
IntakeCleanup = cleanup_mod.IntakeCleanup


class DoctorCore(unittest.TestCase):
    def setUp(self) -> None:
        # Snapshot + clear the global registry so each test is isolated
        self._saved = dict(doctor_mod._REGISTRY)
        doctor_mod._REGISTRY.clear()

    def tearDown(self) -> None:
        doctor_mod._REGISTRY.clear()
        doctor_mod._REGISTRY.update(self._saved)

    def _run(self, coro):
        return asyncio.new_event_loop().run_until_complete(coro)

    def test_all_ok_summary(self):
        @register_check("x")
        async def x(ctx):
            return IntakeCheckResult("x", IntakeCheckStatus.OK.value)

        @register_check("y")
        async def y(ctx):
            return IntakeCheckResult("y", IntakeCheckStatus.OK.value)

        summary = self._run(IntakeDoctor().run("binary.elf", {}))
        self.assertEqual(summary.ok, 2)
        self.assertEqual(summary.warn, 0)
        self.assertEqual(summary.fail, 0)
        self.assertIsNone(summary.worst)

    def test_worst_is_fail_when_present(self):
        @register_check("w")
        async def w(ctx):
            return IntakeCheckResult("w", IntakeCheckStatus.WARN.value, "x")

        @register_check("f")
        async def f(ctx):
            return IntakeCheckResult("f", IntakeCheckStatus.FAIL.value, "y")

        summary = self._run(IntakeDoctor().run("binary.elf", {}))
        self.assertEqual(summary.worst, "fail")

    def test_crashed_check_becomes_fail_not_crash(self):
        @register_check("boom")
        async def boom(ctx):
            raise RuntimeError("kaboom")

        summary = self._run(IntakeDoctor().run("binary.elf", {}))
        self.assertEqual(summary.fail, 1)
        self.assertIn("kaboom", summary.items[0].detail)

    def test_check_runs_only_for_matching_trigger(self):
        @register_check("apk_only", triggers=frozenset({"binary.apk"}))
        async def apk_only(ctx):
            return IntakeCheckResult("apk_only", IntakeCheckStatus.OK.value)

        @register_check("all_intakes")
        async def all_intakes(ctx):
            return IntakeCheckResult("all_intakes", IntakeCheckStatus.OK.value)

        s_elf = self._run(IntakeDoctor().run("binary.elf", {}))
        self.assertEqual({r.name for r in s_elf.items}, {"all_intakes"})

        s_apk = self._run(IntakeDoctor().run("binary.apk", {}))
        self.assertEqual(
            {r.name for r in s_apk.items}, {"apk_only", "all_intakes"}
        )

    def test_check_timeout_marked_skipped(self):
        @register_check("slow")
        async def slow(ctx):
            await asyncio.sleep(1.0)
            return IntakeCheckResult("slow", IntakeCheckStatus.OK.value)

        # Very tight per-check budget forces the skip
        summary = self._run(
            IntakeDoctor(per_check_budget_sec=0.05).run("binary.elf", {})
        )
        self.assertEqual(summary.skipped, 1)
        self.assertIn("timed out", summary.items[0].detail)


class CleanupSweep(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sweep_leaves_fresh_dirs_alone(self):
        fresh = self.root / "strix_workspaces" / "fresh-run"
        fresh.mkdir(parents=True)
        (fresh / "x").write_text("fresh")

        result = IntakeCleanup(self.root).sweep()
        self.assertEqual(result.strix_workspaces_removed, 0)
        self.assertTrue(fresh.exists())

    def test_sweep_removes_old_strix_workspaces(self):
        old = self.root / "strix_workspaces" / "old-run"
        old.mkdir(parents=True)
        (old / "x").write_text("old")

        # Backdate the dir mtime 60 days
        old_time = (
            datetime.now(timezone.utc) - timedelta(days=60)
        ).timestamp()
        import os
        os.utime(old, (old_time, old_time))

        result = IntakeCleanup(self.root).sweep()
        self.assertEqual(result.strix_workspaces_removed, 1)
        self.assertFalse(old.exists())

    def test_sweep_removes_old_source_clones(self):
        old_clone = (
            self.root / "strix_source_clones" / "binary-uuid" / "0"
        )
        old_clone.mkdir(parents=True)
        (old_clone / ".git").mkdir()

        import os
        old_time = (
            datetime.now(timezone.utc) - timedelta(days=30)
        ).timestamp()
        os.utime(old_clone, (old_time, old_time))

        result = IntakeCleanup(self.root).sweep()
        self.assertEqual(result.strix_clones_removed, 1)
        self.assertFalse(old_clone.exists())

    def test_sweep_is_idempotent_on_empty_tree(self):
        result = IntakeCleanup(self.root).sweep()
        self.assertEqual(result.strix_workspaces_removed, 0)
        self.assertEqual(result.strix_clones_removed, 0)
        self.assertEqual(result.errors, [])


if __name__ == "__main__":
    unittest.main()
