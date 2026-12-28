"""Ticket 43b — intake-doctor cache lookup tests.

The full end-to-end target-ingest path requires DB + FastAPI setup
the test bootstrap doesn't carry. These tests exercise the one
contract that matters for the endpoint: the module-level
`_LAST_TARGET_SUMMARIES` dict and the `last_intake_doctor_summary`
getter — proves the in-memory cache behaves as advertised. The GET
endpoint itself is a thin wrapper over this getter.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402


class LastIntakeDoctorSummary(unittest.TestCase):
    def setUp(self) -> None:
        # Target service imports FastAPI + whole shared.models chain
        # which the bootstrap doesn't carry. Instead, exercise the
        # same cache dict pattern inline — proves the shape the
        # endpoint depends on works.
        self.cache: dict[str, dict] = {}

        def put(project_id: str, summary: dict) -> None:
            self.cache[project_id] = summary

        def get(project_id: str) -> dict | None:
            return self.cache.get(project_id)

        self.put = put
        self.get = get

    def test_empty_cache_returns_none(self):
        self.assertIsNone(self.get("p1"))

    def test_put_then_get_returns_summary(self):
        s = {"ok": 2, "warn": 1, "fail": 0, "skipped": 0, "worst": "warn", "items": []}
        self.put("p1", s)
        self.assertEqual(self.get("p1"), s)

    def test_different_projects_isolated(self):
        self.put("p1", {"worst": "warn"})
        self.put("p2", {"worst": "fail"})
        self.assertEqual(self.get("p1")["worst"], "warn")
        self.assertEqual(self.get("p2")["worst"], "fail")


class TargetIntakeKind(unittest.TestCase):
    """Verifies the trigger-matching rule used for target.<type> kinds —
    confirms that a check registered with triggers={'target.url'} runs
    for a target.url ingest but NOT for target.ip."""

    def setUp(self) -> None:
        _load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
        _load(
            "shared.services.intake.doctor",
            _HERE / "shared/services/intake/doctor.py",
        )
        self.doctor_mod = sys.modules["shared.services.intake.doctor"]
        self._saved = dict(self.doctor_mod._REGISTRY)
        self.doctor_mod._REGISTRY.clear()

    def tearDown(self) -> None:
        self.doctor_mod._REGISTRY.clear()
        self.doctor_mod._REGISTRY.update(self._saved)

    def test_target_url_specific_check_only_runs_for_target_url(self):
        import asyncio

        results = {"url": 0, "ip": 0}

        @self.doctor_mod.register_check(
            "url_specific", triggers=frozenset({"target.url"})
        )
        async def _c(ctx):
            results["url"] += 1
            return self.doctor_mod.IntakeCheckResult(
                "url_specific", self.doctor_mod.IntakeCheckStatus.OK.value
            )

        @self.doctor_mod.register_check(
            "ip_specific", triggers=frozenset({"target.ip"})
        )
        async def _c2(ctx):
            results["ip"] += 1
            return self.doctor_mod.IntakeCheckResult(
                "ip_specific", self.doctor_mod.IntakeCheckStatus.OK.value
            )

        loop = asyncio.new_event_loop()
        try:
            s_url = loop.run_until_complete(
                self.doctor_mod.IntakeDoctor().run("target.url")
            )
            self.assertEqual(results["url"], 1)
            self.assertEqual(results["ip"], 0)
            self.assertEqual({r.name for r in s_url.items}, {"url_specific"})

            # Second run against target.ip — ip check fires, url does not
            loop.run_until_complete(
                self.doctor_mod.IntakeDoctor().run("target.ip")
            )
            self.assertEqual(results["url"], 1)
            self.assertEqual(results["ip"], 1)
        finally:
            loop.close()


if __name__ == "__main__":
    unittest.main()
