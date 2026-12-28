"""Unit tests for the npm_audit parser + fetch helpers.

Only exercises tools/npm_audit/parser.py — the DB-scoped scanner lives in
stages/vulnerability_scan/scanners/npm_audit.py and is covered by the
integration suite that has the sqlmodel stack.
"""

from __future__ import annotations

import json
import os
import unittest
import uuid
from unittest.mock import patch

from tools.npm_audit import parser as npm_parser

_LIVE_TESTS = os.environ.get("RENGINE_LIVE_TESTS") == "1"


class ParseCoord(unittest.TestCase):
    def test_simple(self):
        got = npm_parser.parse_coord(
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        )
        self.assertEqual(got, ("lodash", "4.17.21"))

    def test_scoped(self):
        got = npm_parser.parse_coord(
            "https://registry.npmjs.org/@angular/core/-/core-16.2.0.tgz"
        )
        self.assertEqual(got, ("@angular/core", "16.2.0"))

    def test_prerelease(self):
        got = npm_parser.parse_coord(
            "https://registry.npmjs.org/react/-/react-18.3.0-rc.1.tgz"
        )
        self.assertEqual(got, ("react", "18.3.0-rc.1"))

    def test_non_registry_url_skipped(self):
        self.assertIsNone(
            npm_parser.parse_coord(
                "https://github.com/owner/repo/archive/v1.tgz"
            )
        )

    def test_malformed_url_skipped(self):
        self.assertIsNone(npm_parser.parse_coord("not a url"))
        self.assertIsNone(npm_parser.parse_coord(""))
        self.assertIsNone(npm_parser.parse_coord(None))


class FindingFromAdvisory(unittest.TestCase):
    def test_well_formed(self):
        binary_id = uuid.uuid4()
        adv = {
            "id": 1106913,
            "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
            "title": "Command Injection in lodash",
            "severity": "high",
            "vulnerable_versions": "<4.17.21",
            "cwe": ["CWE-77", "CWE-94"],
            "cvss": {
                "score": 7.2,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
            },
        }
        finding = npm_parser.finding_from_advisory(
            binary_id=binary_id, coord=("lodash", "4.17.15"), advisory=adv
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.scanner, "npm_audit")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.binary_id, binary_id)
        self.assertEqual(finding.template_id, "npm.advisory.1106913")
        self.assertEqual(finding.matched_at, "pkg:npm/lodash@4.17.15")
        self.assertIn("CWE-77", finding.cwe_ids)
        self.assertEqual(finding.cvss_score, 7.2)
        self.assertEqual(finding.extra["vulnerable_versions"], "<4.17.21")

    def test_missing_id_skipped(self):
        got = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"title": "t", "severity": "low"},
        )
        self.assertIsNone(got)

    def test_moderate_maps_to_medium(self):
        f = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"id": 1, "severity": "moderate"},
        )
        self.assertEqual(f.severity, "medium")

    def test_unknown_severity_falls_to_info(self):
        f = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"id": 2, "severity": "fatal"},
        )
        self.assertEqual(f.severity, "info")

    def test_malformed_cvss_tolerated(self):
        """A response with cvss as a string (not dict) must not crash."""
        f = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"id": 3, "severity": "high", "cvss": "bogus"},
        )
        self.assertIsNotNone(f)
        self.assertIsNone(f.cvss_score)
        self.assertIsNone(f.cvss_metrics)

    def test_non_string_severity_tolerated(self):
        """A response with severity as a dict must not crash coerce_severity."""
        f = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"id": 4, "severity": {"level": "high"}},
        )
        self.assertIsNotNone(f)
        self.assertEqual(f.severity, "info")

    def test_non_list_cwe_tolerated(self):
        """A response with cwe as a dict must not crash the list comprehension."""
        f = npm_parser.finding_from_advisory(
            binary_id=uuid.uuid4(),
            coord=("x", "1"),
            advisory={"id": 5, "severity": "high", "cwe": {"id": "CWE-77"}},
        )
        self.assertIsNotNone(f)
        self.assertEqual(f.cwe_ids, [])


class Fingerprint(unittest.TestCase):
    def test_stable(self):
        bid = uuid.uuid4()
        a = npm_parser.fingerprint(bid, 42)
        b = npm_parser.fingerprint(bid, 42)
        self.assertEqual(a, b)

    def test_distinct_by_advisory(self):
        bid = uuid.uuid4()
        self.assertNotEqual(
            npm_parser.fingerprint(bid, 1),
            npm_parser.fingerprint(bid, 2),
        )

    def test_distinct_by_binary(self):
        self.assertNotEqual(
            npm_parser.fingerprint(uuid.uuid4(), 42),
            npm_parser.fingerprint(uuid.uuid4(), 42),
        )


class Fetch(unittest.TestCase):
    def test_empty_input_short_circuits(self):
        with patch("urllib.request.urlopen") as m:
            got = npm_parser.fetch({})
            self.assertEqual(got, {})
            m.assert_not_called()

    def test_happy_path(self):
        payload = json.dumps(
            {"lodash": [{"id": 1, "severity": "high", "title": "t"}]}
        ).encode("utf-8")

        class FakeResp:
            def read(self, _n=None):
                return payload

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with patch("urllib.request.urlopen", return_value=FakeResp()):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNotNone(got)
        self.assertIn("lodash", got)
        self.assertEqual(got["lodash"][0]["id"], 1)

    def test_timeout_returns_none(self):
        with patch(
            "urllib.request.urlopen", side_effect=TimeoutError("slow")
        ):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNone(got)

    def test_connection_reset_returns_none(self):
        """OSError family (IncompleteRead, ConnectionResetError, …) is caught."""
        with patch(
            "urllib.request.urlopen",
            side_effect=ConnectionResetError("peer closed"),
        ):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNone(got)

    def test_non_json_returns_none(self):
        class FakeResp:
            def read(self, _n=None):
                return b"<html>not json</html>"

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with patch("urllib.request.urlopen", return_value=FakeResp()):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNone(got)

    def test_non_dict_response_returns_none(self):
        class FakeResp:
            def read(self, _n=None):
                return b"[1,2,3]"

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with patch("urllib.request.urlopen", return_value=FakeResp()):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNone(got)

    def test_oversized_response_returns_none(self):
        class FakeResp:
            def read(self, n=None):
                # Honor the read(limit) contract: return limit bytes exactly.
                return b"x" * (n if n else npm_parser.MAX_RESPONSE_BYTES + 1)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with patch("urllib.request.urlopen", return_value=FakeResp()):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIsNone(got)

    def test_empty_response_dict_is_success(self):
        """Successful empty response is {}, not None. This is the signal
        that the registry answered and found nothing."""

        class FakeResp:
            def read(self, _n=None):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        with patch("urllib.request.urlopen", return_value=FakeResp()):
            got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertEqual(got, {})


@unittest.skipUnless(
    _LIVE_TESTS, "set RENGINE_LIVE_TESTS=1 to hit registry.npmjs.org"
)
class LiveRegistry(unittest.TestCase):
    def test_lodash_old_returns_advisories(self):
        got = npm_parser.fetch({"lodash": ["4.17.15"]})
        self.assertIn("lodash", got)
        self.assertGreater(len(got["lodash"]), 0, "expected at least one advisory")
        # Shape smoke-check: first advisory has an integer id.
        self.assertIsInstance(got["lodash"][0].get("id"), int)

    def test_unknown_package_returns_empty_list(self):
        got = npm_parser.fetch({"zzz-this-package-does-not-exist-xyz": ["1.0.0"]})
        # API returns {} or {name: []} for unknown packages. Both are acceptable.
        self.assertIsInstance(got, dict)


if __name__ == "__main__":
    unittest.main()
