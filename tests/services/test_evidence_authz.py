"""Authz gate test for POST /evidence/ingest.

Operator caught that the 24 payload tests didn't verify the authz
boundary. That gate lives in `assert_target_access` (service-level
helper the route calls). This file exercises every branch of the
helper directly — no FastAPI, no sqlmodel, no running server.

Semantics mirror shared.services.project_access:
    access = None       → superuser; EVERY_PROJECT
    access = frozenset()→ no project membership; deny all
    non-empty           → must contain the target's project_id

The route turns UnauthorizedTarget into the same 404 as a non-existent
target — the service exposes the rule, not the HTTP mapping, so this
test can assert the invariant without the HTTP layer.
"""

from __future__ import annotations

import unittest
import uuid

from shared.services.evidence_bundle.service import (
    UnauthorizedTarget,
    assert_target_access,
)


class AssertTargetAccess(unittest.TestCase):
    def test_superuser_always_passes(self):
        assert_target_access(
            target_project_id=uuid.uuid4(), access=None
        )

    def test_empty_access_denies(self):
        with self.assertRaises(UnauthorizedTarget):
            assert_target_access(
                target_project_id=uuid.uuid4(), access=frozenset()
            )

    def test_member_of_project_passes(self):
        proj = uuid.uuid4()
        assert_target_access(
            target_project_id=proj, access=frozenset({proj})
        )

    def test_non_member_denied(self):
        with self.assertRaises(UnauthorizedTarget):
            assert_target_access(
                target_project_id=uuid.uuid4(),
                access=frozenset({uuid.uuid4()}),
            )

    def test_target_without_project_denied(self):
        """Defensive: a target row with no project_id can't be
        attached to — fail closed, not open."""
        with self.assertRaises(UnauthorizedTarget):
            assert_target_access(target_project_id=None, access=None)

    def test_many_memberships_one_matches(self):
        proj = uuid.uuid4()
        access = frozenset(
            {uuid.uuid4(), proj, uuid.uuid4(), uuid.uuid4()}
        )
        assert_target_access(target_project_id=proj, access=access)


if __name__ == "__main__":
    unittest.main()
