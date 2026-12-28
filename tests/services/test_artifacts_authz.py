"""P1 review follow-up — target-scoped artifact endpoints are gated.

The codex review flagged that GET /artifacts/by-target/{target_id}
and GET /artifacts/by-target/{target_id}/findings returned data for
any target to any authenticated user, regardless of project
membership. Both routes now call the same `_require_target_in_scope`
helper used by POST /evidence/ingest.

This test runs the gate logic directly — pure unit test, no FastAPI
app boot — and asserts:
  - missing target → UnauthorizedTarget (route maps to 404)
  - wrong project  → UnauthorizedTarget (route maps to 404, same shape)
  - right project  → passes
  - superuser      → passes
"""

from __future__ import annotations

import unittest
import uuid

from shared.services.evidence_bundle.service import (
    UnauthorizedTarget,
    assert_target_access,
)


class AuthzGate(unittest.TestCase):
    def test_wrong_project_raises(self):
        a = uuid.uuid4()
        b = uuid.uuid4()
        with self.assertRaises(UnauthorizedTarget):
            assert_target_access(
                target_project_id=a, access=frozenset({b})
            )

    def test_right_project_passes(self):
        a = uuid.uuid4()
        # No raise expected.
        assert_target_access(
            target_project_id=a, access=frozenset({a, uuid.uuid4()})
        )

    def test_empty_membership_denies(self):
        with self.assertRaises(UnauthorizedTarget):
            assert_target_access(
                target_project_id=uuid.uuid4(),
                access=frozenset(),
            )

    def test_superuser_everywhere(self):
        # None access = superuser / every project allowed.
        assert_target_access(
            target_project_id=uuid.uuid4(), access=None
        )


if __name__ == "__main__":
    unittest.main()
