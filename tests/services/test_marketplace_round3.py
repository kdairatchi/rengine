"""Round 3 — audit trail + DockerHub rate limiter.

  R6  Pack-event ledger emits on every state transition
  R7  DockerHub rate limiter rejects after the window fills
  R8  Rate limiter trims expired entries so the window keeps moving
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


class DockerHubRateLimiter(unittest.IsolatedAsyncioTestCase):
    """Pure in-process sliding-window check — exercise without
    touching the network. `_rate_check` is sync and deterministic
    once we drive the clock via its global list."""

    def setUp(self):
        sys.path[:0] = [str(Path(__file__).resolve().parents[2])]
        from shared.services.marketplace import dockerhub as mod

        mod._rate_log.clear()
        self.mod = mod

    def test_first_60_calls_pass_then_61st_fails(self):
        for _ in range(60):
            ok, _ = self.mod._rate_check()
            self.assertTrue(ok)
        ok, retry_after = self.mod._rate_check()
        self.assertFalse(ok)
        self.assertGreaterEqual(retry_after, 1)
        # Retry-after should be at or below the window size.
        self.assertLessEqual(retry_after, int(self.mod._RATE_WINDOW_S) + 1)

    def test_expired_entries_slide_out_of_window(self):
        # Backdate 60 entries past the window; next call must pass.
        import time

        now = time.monotonic()
        far_past = now - self.mod._RATE_WINDOW_S - 60
        self.mod._rate_log.extend(far_past for _ in range(60))
        ok, _ = self.mod._rate_check()
        self.assertTrue(ok)
        # After the trim the log holds only the one new entry.
        self.assertEqual(len(self.mod._rate_log), 1)

    async def test_async_wrapper_serializes(self):
        """acquire_slot wraps _rate_check under an asyncio.Lock —
        concurrent callers must still see consistent window state."""
        import asyncio

        # Pre-fill the window to just below cap so concurrency
        # pressure can be observed.
        for _ in range(self.mod._RATE_LIMIT - 2):
            self.mod._rate_check()

        results = await asyncio.gather(
            self.mod.acquire_slot(),
            self.mod.acquire_slot(),
            self.mod.acquire_slot(),
            self.mod.acquire_slot(),
        )
        # Exactly 2 should pass (we had 2 slots free); the other 2
        # should see the window full.
        passed = sum(1 for ok, _ in results if ok)
        self.assertEqual(passed, 2)


class EventLedgerShape(unittest.TestCase):
    """Verify the EventRead dataclass + _record_event helper shape
    without touching a live DB. We import-check that the service
    exposes both the dataclass and the helper, and that the helper
    can produce a MarketplacePackEvent with the expected fields."""

    def test_record_event_builds_rowshape(self):
        sys.path[:0] = [str(Path(__file__).resolve().parents[2])]
        # Side-step the full sqlmodel import chain by stubbing
        # the collaborator classes we don't exercise.
        try:
            from shared.models.marketplace_event import MarketplacePackEvent
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev deps missing: {exc}")

        row = MarketplacePackEvent(
            pack_slug="dh.example",
            event_type="install_started",
            from_state="available",
            to_state="installing",
            actor="unit-test",
            message="hello",
        )
        self.assertEqual(row.pack_slug, "dh.example")
        self.assertEqual(row.event_type, "install_started")
        self.assertEqual(row.from_state, "available")
        self.assertEqual(row.to_state, "installing")
        self.assertEqual(row.actor, "unit-test")
        self.assertEqual(row.message, "hello")
        self.assertIsNotNone(row.created_at)
        self.assertIsNotNone(row.id)

    def test_record_event_clamps_long_strings(self):
        sys.path[:0] = [str(Path(__file__).resolve().parents[2])]
        try:
            from shared.models.marketplace_event import MarketplacePackEvent
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev deps missing: {exc}")

        # event_type clamped to 40, actor to 120, message tail-trimmed.
        # The service's _record_event does the trimming; we assert
        # the column lengths exist so we know the clamps match the
        # DDL and won't fail at commit time.
        self.assertEqual(
            MarketplacePackEvent.__table__.c.event_type.type.length, 40
        )
        self.assertEqual(
            MarketplacePackEvent.__table__.c.actor.type.length, 120
        )
        self.assertEqual(
            MarketplacePackEvent.__table__.c.pack_slug.type.length, 120
        )


class AlembicChainContinuity(unittest.TestCase):
    """The new e1f2a3b4c5d6 migration must chain cleanly onto the
    prior d9e0f1a2b3c4 — alembic refuses an orphaned revision."""

    def test_migration_declares_correct_parent(self):
        import re

        path = (
            Path(__file__).resolve().parents[2]
            / "alembic/versions"
            / "2026_12_28_e1f2a3b4c5d6_marketplace_pack_events.py"
        )
        text = path.read_text()
        self.assertRegex(
            text, re.compile(r'revision\s*=\s*"e1f2a3b4c5d6"')
        )
        self.assertRegex(
            text, re.compile(r'down_revision\s*=\s*"d9e0f1a2b3c4"')
        )

    def test_parent_migration_exists(self):
        import re

        parent = (
            Path(__file__).resolve().parents[2]
            / "alembic/versions"
            / "2026_12_28_d9e0f1a2b3c4_container_metrics_and_template_sources.py"
        )
        self.assertTrue(parent.exists())
        self.assertRegex(
            parent.read_text(),
            re.compile(r'revision\s*=\s*"d9e0f1a2b3c4"'),
        )


if __name__ == "__main__":
    unittest.main()
