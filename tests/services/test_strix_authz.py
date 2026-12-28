"""Strix routes — same codex P1 authz gap.

Covers the helpers the queue/get/list routes now call:
    _run_visible_to       — visibility filter for one run
    _assert_project_in_scope — rejects a POST body's project_id
                               mismatch (and a direct cross-project
                               attach by a non-superuser)

Pure unit tests — the route-level wiring is exercised by the live
API suite under tests/api/ in CI.
"""

from __future__ import annotations

import unittest
import uuid

import sys
from pathlib import Path

from fastapi import HTTPException

# The helpers live under api/app/api/v1/_authz_helpers.py — a
# sqlmodel-free module so this test can run on hosts that only have
# fastapi installed. Add `api/` to sys.path to import `app.*`.
_API_ROOT = Path(__file__).resolve().parents[2] / "api"
if str(_API_ROOT) not in sys.path:
    sys.path.insert(0, str(_API_ROOT))


def _helpers():
    import importlib

    mod = importlib.import_module("app.api.v1._authz_helpers")
    return mod.run_visible_to, mod.assert_project_in_scope


class RunVisibility(unittest.TestCase):
    def setUp(self):
        self.visible, _ = _helpers()

    def test_superuser_sees_every_run(self):
        self.assertTrue(
            self.visible(run_project_id=uuid.uuid4(), access=None)
        )
        # Even an unassigned (no project_id) run is visible to superuser.
        self.assertTrue(self.visible(run_project_id=None, access=None))

    def test_member_sees_their_own_project_runs(self):
        p = uuid.uuid4()
        self.assertTrue(
            self.visible(run_project_id=p, access=frozenset({p}))
        )

    def test_member_does_not_see_other_project_runs(self):
        self.assertFalse(
            self.visible(
                run_project_id=uuid.uuid4(),
                access=frozenset({uuid.uuid4()}),
            )
        )

    def test_unassigned_runs_hidden_from_non_superuser(self):
        # project_id None + member access → not visible. Prevents a
        # caller from queueing project_id=None to make a run globally
        # readable.
        self.assertFalse(
            self.visible(
                run_project_id=None, access=frozenset({uuid.uuid4()})
            )
        )

    def test_empty_access_blocks_everything_except_for_superuser(self):
        self.assertFalse(
            self.visible(run_project_id=uuid.uuid4(), access=frozenset())
        )


class ProjectScopeAssertion(unittest.TestCase):
    def setUp(self):
        _, self.assert_in_scope = _helpers()

    def test_passes_when_project_id_none(self):
        # Routes allow omission; body validation handles anything stricter.
        self.assert_in_scope(project_id=None, access=frozenset())
        self.assert_in_scope(project_id=None, access=None)

    def test_superuser_always_passes(self):
        self.assert_in_scope(project_id=uuid.uuid4(), access=None)

    def test_passes_when_member(self):
        p = uuid.uuid4()
        self.assert_in_scope(project_id=p, access=frozenset({p}))

    def test_raises_404_when_not_member(self):
        with self.assertRaises(HTTPException) as cm:
            self.assert_in_scope(
                project_id=uuid.uuid4(),
                access=frozenset({uuid.uuid4()}),
            )
        self.assertEqual(cm.exception.status_code, 404)
        # Same shape as target.not_found — no existence oracle.
        self.assertIn("project.not_found", str(cm.exception.detail))


if __name__ == "__main__":
    unittest.main()
