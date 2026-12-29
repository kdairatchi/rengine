"""Unit tests for tools.jwt_hack.parser."""

from __future__ import annotations

import json
import unittest

from tools.jwt_hack.parser import (
    SEVERITY_RANK,
    ScanFinding,
    ScanResult,
    parse_scan_json,
)


REAL_SAMPLE = json.dumps(
    {
        "success": True,
        "token_type": "jwt",
        "algorithm": "HS256",
        "typ": "JWT",
        "strict_decode_ok": True,
        "strict_decode_error": None,
        "results": [
            {
                "name": "None Algorithm",
                "vulnerable": False,
                "details": "Token does not use 'none' algorithm",
                "severity": "INFO",
            },
            {
                "name": "Algorithm Confusion",
                "vulnerable": True,
                "details": "HS256 + RSA public key",
                "severity": "HIGH",
            },
            {
                "name": "Kid Header",
                "vulnerable": True,
                "details": "kid injection possible",
                "severity": "MEDIUM",
            },
        ],
    }
)


MALFORMED = json.dumps(
    {
        "success": False,
        "token_type": "jwt",
        "algorithm": "",
        "typ": "",
        "strict_decode_ok": False,
        "strict_decode_error": "invalid base64 in payload",
        "results": [],
    }
)


class ParseScanJson(unittest.TestCase):
    def test_parses_decodable_with_findings(self):
        out = parse_scan_json(REAL_SAMPLE)
        assert out is not None
        self.assertTrue(out.success)
        self.assertTrue(out.strict_decode_ok)
        self.assertEqual(out.algorithm, "HS256")
        self.assertEqual(len(out.findings), 3)
        self.assertEqual(len(out.vulnerabilities), 2)

    def test_worst_severity_picks_high_over_medium(self):
        out = parse_scan_json(REAL_SAMPLE)
        assert out is not None
        self.assertEqual(out.worst_severity, "HIGH")

    def test_worst_severity_none_when_no_vulns(self):
        out = parse_scan_json(
            json.dumps(
                {
                    "success": True,
                    "strict_decode_ok": True,
                    "results": [
                        {
                            "name": "None Algorithm",
                            "vulnerable": False,
                            "severity": "INFO",
                            "details": "",
                        }
                    ],
                }
            )
        )
        assert out is not None
        self.assertIsNone(out.worst_severity)

    def test_parses_malformed_token(self):
        out = parse_scan_json(MALFORMED)
        assert out is not None
        self.assertFalse(out.strict_decode_ok)
        self.assertEqual(out.strict_decode_error, "invalid base64 in payload")
        self.assertEqual(out.findings, [])

    def test_empty_stdout_returns_none(self):
        self.assertIsNone(parse_scan_json(""))
        self.assertIsNone(parse_scan_json("   \n"))

    def test_non_dict_json_returns_none(self):
        self.assertIsNone(parse_scan_json("[1,2,3]"))
        self.assertIsNone(parse_scan_json('"just a string"'))

    def test_malformed_json_returns_none(self):
        self.assertIsNone(parse_scan_json("{not valid"))

    def test_banner_prefix_still_parses(self):
        """If a future jwt-hack release stops suppressing the banner on
        --json, the fallback last-{…} scan should still find the object."""
        stdout = "banner noise {not a dict}\n" + REAL_SAMPLE + "\ntrailing noise"
        out = parse_scan_json(stdout)
        assert out is not None
        self.assertTrue(out.success)

    def test_severity_rank_table_is_ordered(self):
        self.assertGreater(SEVERITY_RANK["CRITICAL"], SEVERITY_RANK["HIGH"])
        self.assertGreater(SEVERITY_RANK["HIGH"], SEVERITY_RANK["MEDIUM"])
        self.assertGreater(SEVERITY_RANK["MEDIUM"], SEVERITY_RANK["LOW"])
        self.assertGreater(SEVERITY_RANK["LOW"], SEVERITY_RANK["INFO"])

    def test_non_dict_result_rows_ignored(self):
        stdout = json.dumps(
            {
                "success": True,
                "strict_decode_ok": True,
                "results": [
                    "garbage",
                    None,
                    {
                        "name": "crit Header",
                        "vulnerable": True,
                        "severity": "LOW",
                        "details": "",
                    },
                ],
            }
        )
        out = parse_scan_json(stdout)
        assert out is not None
        self.assertEqual(len(out.findings), 1)
        self.assertEqual(out.findings[0].name, "crit Header")


if __name__ == "__main__":
    unittest.main()
