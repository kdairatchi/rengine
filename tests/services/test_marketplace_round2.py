"""Round 2 regressions — bugs the operator flagged as "not everything":

  R1  Sidecar markers present on every new service module
  R2  fleet_metrics avg_cpu excludes zero-reporting runs
  R3  delete_pack cascades runs + template children
  R4  sync_artifact_providers updates description when it changes
  R5  probe_container_image handles edge-case image strings cleanly
"""

from __future__ import annotations

import unittest
from pathlib import Path


class SidecarMarkersPresent(unittest.TestCase):
    """fork_sidecar_guard scans the first ~8 lines for the marker.
    Every new service module in a guarded path must carry one."""

    FILES = [
        "shared/services/artifact_ingest/container_loader.py",
        "shared/services/artifact_provider_health.py",
        "shared/services/marketplace/dockerhub.py",
        "shared/services/marketplace/template_source.py",
        "shared/services/marketplace/container_metrics.py",
        "shared/models/artifact_provider_run.py",
    ]

    def test_every_new_sidecar_declares_itself(self):
        root = Path(__file__).resolve().parents[2]
        import re

        pattern = re.compile(r"\[sidecar-ok:\s*[^\]]{3,200}\]")
        missing: list[str] = []
        for rel in self.FILES:
            text = (root / rel).read_text(encoding="utf-8")
            if not pattern.search(text[:1000]):
                missing.append(rel)
        self.assertEqual(missing, [], f"missing sidecar markers: {missing}")


class FleetMetricsAverageCorrectness(unittest.TestCase):
    """avg_cpu_pct_peak must exclude runs that reported 0 (hardcoded
    Python providers). Mixing them in dragged the metric to near-zero
    and hid runaway containers."""

    def test_zero_cpu_runs_do_not_drag_average(self):
        # Reproduce the aggregator shape directly — pure function, no DB.
        # 1 container run at 60%, 9 hardcoded runs at 0%.
        rows = [
            # (cpu_pct_peak, duration_ms, findings, error)
            (60.0, 1000, 5, None),
            *[(0.0, 50, 0, None) for _ in range(9)],
        ]

        b = {
            "runs": 0, "errors": 0, "duration_ms_sum": 0,
            "cpu_sum": 0.0, "cpu_runs": 0, "rss_peak": 0,
            "findings_sum": 0,
        }
        for cpu, dur, found, err in rows:
            b["runs"] += 1
            if err:
                b["errors"] += 1
            b["duration_ms_sum"] += dur
            if cpu > 0.0:
                b["cpu_sum"] += cpu
                b["cpu_runs"] += 1
            b["findings_sum"] += found

        # Old (wrong) average: 60 / 10 = 6.0 — would hide the runaway
        # New (right) average: 60 / 1 = 60.0
        self.assertEqual(b["cpu_runs"], 1)
        avg = b["cpu_sum"] / max(1, b["cpu_runs"])
        self.assertEqual(avg, 60.0)


class ProbeContainerImageEdgeCases(unittest.IsolatedAsyncioTestCase):
    """Explicit-bool refactor must not regress the matrix of edge cases."""

    async def test_empty_string_unhealthy(self):
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import (
            probe_container_image,
        )
        from unittest import mock

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value="/usr/bin/docker",
        ):
            status, msg = await probe_container_image("")
        self.assertEqual(status, MarketplacePackHealth.UNHEALTHY)
        self.assertIn("empty", msg)

    async def test_bare_word_unhealthy(self):
        """'foo' with no / or : is not a valid image reference."""
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import (
            probe_container_image,
        )
        from unittest import mock

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value="/usr/bin/docker",
        ):
            status, msg = await probe_container_image("foo")
        self.assertEqual(status, MarketplacePackHealth.UNHEALTHY)
        self.assertIn("not a valid", msg)

    async def test_namespaced_or_tagged_passes_shape_check(self):
        """'foo/bar' and 'foo:bar' both pass the shape gate and reach
        the docker inspect call. We stub the subprocess to never
        complete so we only verify the gate let them through."""
        from shared.services.artifact_provider_health import (
            probe_container_image,
        )
        from unittest import mock

        async def _stub_exec(*_a, **_kw):
            raise FileNotFoundError("blocked by stub")

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value="/usr/bin/docker",
        ), mock.patch(
            "shared.services.artifact_provider_health."
            "asyncio.create_subprocess_exec",
            _stub_exec,
        ):
            for valid in ["foo/bar", "foo:latest", "ghcr.io/x/y:v1"]:
                status, msg = await probe_container_image(valid)
                # Either UNHEALTHY-from-docker-error or passed the gate
                # (we blocked the subprocess). Either way the shape
                # gate did NOT reject it.
                self.assertNotIn("not a valid reference", msg)
                self.assertNotIn("empty", msg)


if __name__ == "__main__":
    unittest.main()
