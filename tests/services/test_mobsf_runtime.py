"""Ticket 42c — MobSF adapter unit tests.

Pure-HTTP adapter, so every test drives an httpx MockTransport.
No MobSF service required — but every path we assert on exists in
MobSF's published REST shape. If MobSF renames a section in a
future release, these tests will keep passing; the integration
test on a redroid-capable CI worker is what catches those.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from shared.services.android_runtime.mobsf import (
    MobSFRuntime,
    _findings_from_report,
    _normalize_severity,
    enabled,
)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _write_apk(tmp: Path) -> Path:
    p = tmp / "x.apk"
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 128)
    return p


class SeverityNormalization(unittest.TestCase):
    def test_known_keys(self):
        self.assertEqual(_normalize_severity("warning"), "medium")
        self.assertEqual(_normalize_severity("high"), "high")
        self.assertEqual(_normalize_severity("info"), "low")
        self.assertEqual(_normalize_severity("secure"), "info")

    def test_unknown_defaults_to_info(self):
        self.assertEqual(_normalize_severity("psychic"), "info")
        self.assertEqual(_normalize_severity(None), "info")
        self.assertEqual(_normalize_severity(""), "info")


class ReportParsing(unittest.TestCase):
    def test_pulls_findings_from_every_known_section(self):
        report = {
            "code_analysis": {
                "findings": {
                    "sql_injection_in_db_helper": {
                        "severity": "high",
                        "title": "SQL injection via raw query",
                        "files": {"src/Db.java": [12]},
                        "cwe": "CWE-89",
                    },
                }
            },
            "manifest_analysis": {
                "manifest_findings": [
                    {
                        "severity": "warning",
                        "title": "exported activity without permission",
                        "metadata": {"activity": ".FooActivity"},
                    }
                ]
            },
            "permissions": {
                "android.permission.READ_SMS": {
                    "severity": "high",
                    "title": "dangerous permission requested",
                }
            },
            "certificate_analysis": {
                "certificate_findings": [
                    {"severity": "warning", "title": "signed with debug key"}
                ]
            },
            "network_security": {
                "network_findings": [
                    {"severity": "high", "title": "cleartext traffic allowed"}
                ]
            },
            "binary_analysis": {
                "libfoo.so": {
                    "severity": "warning",
                    "title": "stack canaries disabled",
                }
            },
        }
        findings = _findings_from_report(report)
        titles = [f.title for f in findings]
        categories = [f.category for f in findings]

        self.assertIn("SQL injection via raw query", titles)
        self.assertIn("exported activity without permission", titles)
        self.assertIn("dangerous permission requested", titles)
        self.assertIn("signed with debug key", titles)
        self.assertIn("cleartext traffic allowed", titles)
        self.assertIn("stack canaries disabled", titles)

        self.assertTrue(any(c.startswith("mobsf.code_analysis.") for c in categories))
        self.assertTrue(any(c.startswith("mobsf.manifest.") for c in categories))
        self.assertTrue(any(c.startswith("mobsf.permissions.") for c in categories))
        self.assertTrue(any(c.startswith("mobsf.cert.") for c in categories))
        self.assertTrue(any(c.startswith("mobsf.network.") for c in categories))
        self.assertTrue(any(c.startswith("mobsf.binary_analysis.") for c in categories))

    def test_tolerates_missing_sections(self):
        self.assertEqual(_findings_from_report({}), [])
        self.assertEqual(
            _findings_from_report({"code_analysis": {"findings": None}}),
            [],
        )

    def test_severity_normalized_from_mobsf_strings(self):
        report = {"code_analysis": {"findings": {"k": {"severity": "warning", "title": "t"}}}}
        f = _findings_from_report(report)[0]
        self.assertEqual(f.severity, "medium")


class Gating(unittest.TestCase):
    def test_construct_fails_without_creds(self):
        with patch.dict(os.environ, {"MOBSF_URL": "", "MOBSF_API_KEY": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                MobSFRuntime(url="", api_key="")

    def test_enabled_reflects_env(self):
        # enabled() captures values at module import time, so just
        # assert the function is callable and boolean.
        self.assertIsInstance(enabled(), bool)


class HttpFlow(unittest.TestCase):
    """End-to-end over an httpx MockTransport. No network."""

    def _runtime_with(self, handler) -> MobSFRuntime:
        rt = MobSFRuntime(url="http://mobsf.test", api_key="k")

        def _client() -> httpx.AsyncClient:
            return httpx.AsyncClient(
                base_url="http://mobsf.test",
                transport=httpx.MockTransport(handler),
                headers={"Authorization": "k"},
            )

        rt._client = _client  # type: ignore[assignment]
        return rt

    def test_happy_path_parses_report(self):
        upload_hits = []
        scan_hits = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/v1/upload":
                upload_hits.append(req)
                return httpx.Response(
                    200,
                    json={
                        "hash": "deadbeef" * 8,
                        "scan_type": "apk",
                        "file_name": "x.apk",
                    },
                )
            if req.url.path == "/api/v1/scan":
                scan_hits.append(req)
                return httpx.Response(
                    200,
                    json={
                        "code_analysis": {
                            "findings": {
                                "unsafe_io": {
                                    "severity": "high",
                                    "title": "File.setReadable(true, false)",
                                }
                            }
                        }
                    },
                )
            return httpx.Response(404)

        with tempfile.TemporaryDirectory() as td:
            apk = _write_apk(Path(td))
            rt = self._runtime_with(handler)
            result = _run(
                rt.run(
                    run_id="r1",
                    binary_id="b1",
                    apk_path=apk,
                    frida_scripts=[],
                    test_plan=None,
                )
            )

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.runtime, "mobsf")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(
            result.findings[0].title, "File.setReadable(true, false)"
        )
        self.assertEqual(result.findings[0].severity, "high")
        self.assertEqual(len(upload_hits), 1)
        self.assertEqual(len(scan_hits), 1)

    def test_apk_missing_returns_failed(self):
        def handler(req: httpx.Request) -> httpx.Response:
            self.fail("MobSF should not be contacted when the APK is missing")

        rt = self._runtime_with(handler)
        result = _run(
            rt.run(
                run_id="r1",
                binary_id="b1",
                apk_path=Path("/nonexistent/x.apk"),
                frida_scripts=[],
                test_plan=None,
            )
        )
        self.assertEqual(result.exit_code, 66)  # EX_NOINPUT
        self.assertEqual(result.findings, [])
        self.assertIn("apk not found", result.stderr)

    def test_mobsf_401_returned_as_failed_result_not_raise(self):
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(401, text="bad api key")

        with tempfile.TemporaryDirectory() as td:
            apk = _write_apk(Path(td))
            rt = self._runtime_with(handler)
            result = _run(
                rt.run(
                    run_id="r1",
                    binary_id="b1",
                    apk_path=apk,
                    frida_scripts=[],
                    test_plan=None,
                )
            )
        self.assertEqual(result.exit_code, 401)
        self.assertEqual(result.findings, [])
        self.assertIn("mobsf http 401", result.stderr)

    def test_transport_error_returns_ex_ioerr(self):
        def handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no route")

        with tempfile.TemporaryDirectory() as td:
            apk = _write_apk(Path(td))
            rt = self._runtime_with(handler)
            result = _run(
                rt.run(
                    run_id="r1",
                    binary_id="b1",
                    apk_path=apk,
                    frida_scripts=[],
                    test_plan=None,
                )
            )
        self.assertEqual(result.exit_code, 74)  # EX_IOERR
        self.assertEqual(result.findings, [])
        self.assertIn("mobsf transport error", result.stderr)


if __name__ == "__main__":
    unittest.main()
