"""Ticket 40c — strix_findings_to_binary_rows bridge tests."""

from __future__ import annotations

import sys
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load(
    "shared.services.strix.bridge",
    _HERE / "shared/services/strix/bridge.py",
)

bridge = sys.modules["shared.services.strix.bridge"]
strix_findings_to_binary_rows = bridge.strix_findings_to_binary_rows


class BridgeShape(unittest.TestCase):
    def test_empty_result_returns_empty(self):
        self.assertEqual(
            strix_findings_to_binary_rows(
                {}, binary_id=uuid.uuid4(), project_id=None
            ),
            [],
        )

    def test_missing_findings_key_returns_empty(self):
        self.assertEqual(
            strix_findings_to_binary_rows(
                {"target": "x"}, binary_id=uuid.uuid4(), project_id=None
            ),
            [],
        )

    def test_single_finding_populates_row(self):
        bid = uuid.uuid4()
        pid = uuid.uuid4()
        rows = strix_findings_to_binary_rows(
            {
                "findings": [
                    {
                        "title": "Reflected XSS in search",
                        "severity": "high",
                        "description": "input echoed",
                        "url": "https://x/s?q=1",
                        "cwe_ids": ["CWE-79"],
                        "cve_ids": [],
                        "evidence": {"payload": "<img>"},
                    }
                ]
            },
            binary_id=bid,
            project_id=pid,
        )
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["binary_id"], bid)
        self.assertEqual(r["project_id"], pid)
        self.assertEqual(r["capability_name"], "strix.source_audit")
        self.assertEqual(r["severity"], "high")
        self.assertEqual(r["cwe_ids"], ["CWE-79"])
        self.assertEqual(r["evidence"], {"payload": "<img>"})
        self.assertEqual(r["matched_at"], "https://x/s?q=1")
        # Fingerprint is stable + 16 hex chars
        self.assertEqual(len(r["fingerprint"]), 16)

    def test_fingerprint_is_stable_across_runs(self):
        bid = uuid.uuid4()
        payload = {
            "findings": [
                {"title": "SQLi", "severity": "critical", "url": "/a?x=1"}
            ]
        }
        r1 = strix_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None
        )
        r2 = strix_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None
        )
        self.assertEqual(r1[0]["fingerprint"], r2[0]["fingerprint"])

    def test_severity_coerced_to_known_value(self):
        rows = strix_findings_to_binary_rows(
            {
                "findings": [
                    {"title": "a", "severity": "SUPER"},
                    {"title": "b", "severity": None},
                    {"title": "c"},  # severity missing
                    {"title": "d", "severity": "HIGH"},  # uppercase
                ]
            },
            binary_id=uuid.uuid4(),
            project_id=None,
        )
        self.assertEqual(
            [r["severity"] for r in rows],
            ["unknown", "unknown", "unknown", "high"],
        )

    def test_empty_title_gets_hash_prefix_slug(self):
        rows = strix_findings_to_binary_rows(
            {"findings": [{"title": "", "severity": "low"}]},
            binary_id=uuid.uuid4(),
            project_id=None,
        )
        self.assertTrue(rows[0]["template_id"].startswith("strix.unnamed."))

    def test_non_dict_findings_skipped(self):
        rows = strix_findings_to_binary_rows(
            {"findings": [None, "oops", {"title": "ok", "severity": "low"}]},
            binary_id=uuid.uuid4(),
            project_id=None,
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["template_id"], "strix.ok")


if __name__ == "__main__":
    unittest.main()
