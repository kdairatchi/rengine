"""Tests for the scanner-marketplace extensions."""

from __future__ import annotations

import unittest
from unittest import mock

from fastapi import HTTPException

from api.app.services.scan_context import _validate_scanner_toggles


class ScannerTogglesValidatorTests(unittest.TestCase):
    def test_empty_valid(self):
        _validate_scanner_toggles({})

    def test_none_valid(self):
        _validate_scanner_toggles(None)

    def test_bool_values_valid(self):
        _validate_scanner_toggles(
            {"zword.strings_hygiene": False, "rea.audit_release_exposure": True}
        )

    def test_unknown_capability_allowed(self):
        """Unknown capability_names are staged for future providers."""
        _validate_scanner_toggles({"future.scanner.pack": True})

    def test_non_bool_value_rejected(self):
        with self.assertRaises(HTTPException) as cm:
            _validate_scanner_toggles({"zword.strings_hygiene": "yes"})
        self.assertEqual(cm.exception.status_code, 400)
        self.assertIn("bool", cm.exception.detail)

    def test_int_value_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_scanner_toggles({"zword.strings_hygiene": 1})

    def test_empty_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_scanner_toggles({"": True})

    def test_slash_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_scanner_toggles({"../etc/passwd": True})

    def test_null_byte_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_scanner_toggles({"a\x00b": True})


class DispatcherToggleTests(unittest.TestCase):
    """Verify analyze_blob honors scan_ctx.scanner_toggles."""

    def _make_provider(self, cap_name, findings=()):
        provider = mock.MagicMock()
        provider.capability_name = cap_name
        provider.supports = mock.MagicMock(return_value=True)
        provider.run = mock.MagicMock(return_value=findings)
        return provider

    def test_toggle_false_skips_provider(self):
        from stages.artifact_analysis.stage import analyze_blob

        p1 = self._make_provider("zword.strings_hygiene")
        p2 = self._make_provider("rea.audit_release_exposure")

        class _Ctx:
            scanner_toggles = {"zword.strings_hygiene": False}

        blob = mock.MagicMock()
        blob.sha256 = "deadbeef"
        blob.path = "/tmp/nope"
        with mock.patch(
            "stages.artifact_analysis.stage._read_blob_for_detection",
            return_value=None,
        ):
            result = analyze_blob(
                blob, kind="elf", providers=[p1, p2], scan_ctx=_Ctx()
            )

        p1.run.assert_not_called()
        p2.run.assert_called_once()

        # Both should appear in runs — one as skipped, one as real
        caps = {r.capability_name: r for r in result.runs}
        self.assertIn("zword.strings_hygiene", caps)
        self.assertEqual(
            caps["zword.strings_hygiene"].skipped_reason,
            "scan_ctx.scanner_toggles disabled this provider",
        )
        self.assertEqual(caps["rea.audit_release_exposure"].error, "")

    def test_missing_toggle_runs_provider(self):
        """Absence of a toggle key = fleet default = run."""
        from stages.artifact_analysis.stage import analyze_blob

        p = self._make_provider("zword.strings_hygiene")
        blob = mock.MagicMock()
        blob.sha256 = "deadbeef"
        blob.path = "/tmp/nope"
        with mock.patch(
            "stages.artifact_analysis.stage._read_blob_for_detection",
            return_value=None,
        ):
            result = analyze_blob(
                blob, kind="elf", providers=[p], scan_ctx=None
            )
        p.run.assert_called_once()
        self.assertEqual(len(result.runs), 1)

    def test_dict_scan_ctx_shape_works(self):
        """ScanContext can be a dict or an object — both paths work."""
        from stages.artifact_analysis.stage import analyze_blob

        p = self._make_provider("zword.strings_hygiene")
        blob = mock.MagicMock()
        blob.sha256 = "deadbeef"
        blob.path = "/tmp/nope"
        scan_ctx = {"scanner_toggles": {"zword.strings_hygiene": False}}
        with mock.patch(
            "stages.artifact_analysis.stage._read_blob_for_detection",
            return_value=None,
        ):
            result = analyze_blob(
                blob, kind="elf", providers=[p], scan_ctx=scan_ctx
            )
        p.run.assert_not_called()
        self.assertEqual(result.runs[0].skipped_reason, "scan_ctx.scanner_toggles disabled this provider")


class HealthProbeTests(unittest.IsolatedAsyncioTestCase):
    """The live doctor probe for each capability prefix."""

    async def test_fork_native_is_always_healthy(self):
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import probe_capability

        status, msg = await probe_capability("fork.strings.secrets")
        self.assertEqual(status, MarketplacePackHealth.HEALTHY)
        self.assertIn("pure-python", msg)

    async def test_unknown_prefix_returns_unknown(self):
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import probe_capability

        status, msg = await probe_capability("mystery.scanner.foo")
        self.assertEqual(status, MarketplacePackHealth.UNKNOWN)
        self.assertIn("no health probe wired", msg)

    async def test_missing_binary_is_unhealthy(self):
        """When zword isn't on $PATH, report UNHEALTHY with a helpful
        message. Patch shutil.which to simulate missing binary."""
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import probe_capability

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value=None,
        ):
            status, msg = await probe_capability("zword.strings_hygiene")
        self.assertEqual(status, MarketplacePackHealth.UNHEALTHY)
        self.assertIn("not on $PATH", msg)


if __name__ == "__main__":
    unittest.main()
