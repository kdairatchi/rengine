"""Ticket 44b — install-recipe runner tests.

Pure subprocess + asyncio; no DB. Confirms the safety contract:
scoped env, hard timeout, log tail capture, exit-code mapping.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from tests.services._fixtures import _HERE, _load

_load(
    "shared.services.marketplace.installer",
    _HERE / "shared/services/marketplace/installer.py",
)
import sys  # noqa: E402

installer = sys.modules["shared.services.marketplace.installer"]
run_install_recipe = installer.run_install_recipe


class RecipeRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._tmp = tempfile.TemporaryDirectory()
        self.media = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()
        self.loop.close()

    def _run(self, **kw):
        return self.loop.run_until_complete(
            run_install_recipe(media_root=self.media, **kw)
        )

    def test_empty_recipe_returns_success(self):
        r = self._run(recipe="", slug="noop", timeout_sec=10)
        self.assertEqual(r.exit_code, 0)
        self.assertIsNone(r.error)
        self.assertIn("no recipe", r.log)

    def test_whitespace_recipe_treated_as_empty(self):
        r = self._run(recipe="   \n\t  ", slug="noop", timeout_sec=10)
        self.assertEqual(r.exit_code, 0)

    def test_successful_recipe_captures_log(self):
        r = self._run(
            recipe="echo hello; echo world >&2",
            slug="demo",
            timeout_sec=10,
        )
        self.assertEqual(r.exit_code, 0)
        self.assertIsNone(r.error)
        self.assertIn("hello", r.log)
        self.assertIn("world", r.log)

    def test_env_scoped_to_pack(self):
        """PACK_SLUG, CACHE_DIR, MEDIA_ROOT are exported; parent env is NOT."""
        import os

        os.environ["MARKETPLACE_SECRET_LEAK_TEST"] = "should-not-be-visible"
        try:
            r = self._run(
                recipe=(
                    'echo "slug=$PACK_SLUG"; '
                    'echo "media=$MEDIA_ROOT"; '
                    'echo "leak=${MARKETPLACE_SECRET_LEAK_TEST:-NONE}"'
                ),
                slug="scoped",
                timeout_sec=10,
            )
        finally:
            os.environ.pop("MARKETPLACE_SECRET_LEAK_TEST", None)

        self.assertEqual(r.exit_code, 0)
        self.assertIn("slug=scoped", r.log)
        self.assertIn(f"media={self.media}", r.log)
        self.assertIn("leak=NONE", r.log)

    def test_nonzero_exit_sets_error(self):
        r = self._run(
            recipe="echo stdout; echo stderr >&2; exit 7",
            slug="failer",
            timeout_sec=10,
        )
        self.assertEqual(r.exit_code, 7)
        self.assertIsNotNone(r.error)
        self.assertIn("stderr", r.error)

    def test_timeout_returns_124(self):
        r = self._run(
            recipe="sleep 30",
            slug="slow",
            timeout_sec=2,
        )
        self.assertEqual(r.exit_code, 124)
        self.assertIn("exceeded", r.error)
        self.assertIn("TIMED OUT", r.log)

    def test_log_tail_capped_at_8kb(self):
        # Emit ~20KB — expect tail to be <= 8192 bytes
        r = self._run(
            recipe='for i in $(seq 1 400); do echo "line-$i line-$i line-$i line-$i line-$i"; done',
            slug="loud",
            timeout_sec=15,
        )
        self.assertEqual(r.exit_code, 0)
        self.assertLessEqual(len(r.log), 8192 + 32)  # tiny margin for stderr marker

    def test_workdir_cleaned_up_on_success(self):
        """The per-run scratch dir must not survive."""
        r = self._run(
            recipe="pwd > /tmp/pack-workdir-hint",
            slug="cleanup",
            timeout_sec=10,
        )
        self.assertEqual(r.exit_code, 0)
        hint = Path("/tmp/pack-workdir-hint")
        if hint.exists():
            workdir = hint.read_text().strip()
            self.assertFalse(
                Path(workdir).exists(),
                f"Scratch dir {workdir} survived the run",
            )
            hint.unlink()


if __name__ == "__main__":
    unittest.main()
