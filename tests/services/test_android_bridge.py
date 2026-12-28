"""Ticket 49-01 — AndroidRun → BinaryFinding bridge unit tests.

The converter is a pure function; these tests cover its decisions:
severity coercion, capability naming by runtime, fingerprint
stability across re-runs, template_id slug rules, evidence tolerance,
and empty / malformed payload shapes.

Celery wiring is exercised by an integration test on a real DB in
CI (there is no sqlmodel on this host).
"""

from __future__ import annotations

import unittest
import uuid

from shared.services.android_runtime.bridge import (
    _coerce_severity,
    _fingerprint,
    _slug,
    android_findings_to_binary_rows,
)


class Severity(unittest.TestCase):
    def test_known_lowercased(self):
        self.assertEqual(_coerce_severity("High"), "high")
        self.assertEqual(_coerce_severity(" critical "), "critical")

    def test_unknown_is_unknown(self):
        self.assertEqual(_coerce_severity("psychic"), "unknown")
        self.assertEqual(_coerce_severity(None), "unknown")
        self.assertEqual(_coerce_severity(""), "unknown")


class Slug(unittest.TestCase):
    def test_category_wins_over_title(self):
        self.assertEqual(
            _slug("network.cleartext", "whatever"),
            "android.network_cleartext",
        )

    def test_title_fallback_when_category_empty(self):
        self.assertEqual(
            _slug("", "Cleartext traffic allowed"),
            "android.cleartext_traffic_allowed",
        )

    def test_hash_fallback_when_title_all_symbols(self):
        out = _slug("", "@@@")
        self.assertTrue(out.startswith("android.unnamed."))


class Fingerprint(unittest.TestCase):
    def test_stable_across_calls(self):
        a = _fingerprint("cap", "cat", "title")
        b = _fingerprint("cap", "cat", "title")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 16)

    def test_changes_with_any_input(self):
        base = _fingerprint("cap", "cat", "title")
        self.assertNotEqual(base, _fingerprint("cap2", "cat", "title"))
        self.assertNotEqual(base, _fingerprint("cap", "cat2", "title"))
        self.assertNotEqual(base, _fingerprint("cap", "cat", "title2"))


class Convert(unittest.TestCase):
    def _result(self, findings):
        return {"findings": findings}

    def test_empty_and_malformed_payloads_return_empty_list(self):
        bid = uuid.uuid4()
        # None, {}, missing key, null findings all return [].
        for payload in (None, {}, {"findings": None}, {"findings": []}):
            self.assertEqual(
                android_findings_to_binary_rows(
                    payload or {},
                    binary_id=bid,
                    project_id=None,
                    runtime="redroid",
                ),
                [],
            )

    def test_happy_path_shape(self):
        bid = uuid.uuid4()
        pid = uuid.uuid4()
        rows = android_findings_to_binary_rows(
            self._result(
                [
                    {
                        "title": "cleartext http observed",
                        "severity": "medium",
                        "category": "network.cleartext",
                        "description": "adb logcat shows http://…",
                        "evidence": {"url": "http://evil.example"},
                        "cwe_ids": ["CWE-319"],
                        "cve_ids": [],
                    }
                ]
            ),
            binary_id=bid,
            project_id=pid,
            runtime="redroid",
        )
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["binary_id"], bid)
        self.assertEqual(r["project_id"], pid)
        self.assertEqual(r["capability_name"], "android.dynamic_analysis.redroid")
        self.assertEqual(r["template_id"], "android.network_cleartext")
        self.assertEqual(r["severity"], "medium")
        self.assertEqual(r["matched_at"], "cleartext http observed")
        self.assertEqual(r["evidence"], {"url": "http://evil.example"})
        self.assertEqual(r["cwe_ids"], ["CWE-319"])
        self.assertEqual(len(r["fingerprint"]), 16)

    def test_capability_name_varies_with_runtime(self):
        bid = uuid.uuid4()
        payload = self._result([{"title": "t", "severity": "info"}])
        a = android_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None, runtime="redroid"
        )
        b = android_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None, runtime="mobsf"
        )
        self.assertEqual(a[0]["capability_name"], "android.dynamic_analysis.redroid")
        self.assertEqual(b[0]["capability_name"], "android.dynamic_analysis.mobsf")

    def test_non_dict_findings_entries_are_skipped(self):
        bid = uuid.uuid4()
        rows = android_findings_to_binary_rows(
            self._result(["string", 42, None, {"title": "survives"}]),
            binary_id=bid,
            project_id=None,
            runtime="redroid",
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["matched_at"], "survives")

    def test_non_dict_evidence_coerced_to_empty(self):
        bid = uuid.uuid4()
        rows = android_findings_to_binary_rows(
            self._result([{"title": "t", "evidence": "oops"}]),
            binary_id=bid,
            project_id=None,
            runtime="redroid",
        )
        self.assertEqual(rows[0]["evidence"], {})

    def test_rerun_same_input_same_fingerprint(self):
        """Re-running on the same APK must not spawn duplicate rows."""
        bid = uuid.uuid4()
        payload = self._result(
            [
                {
                    "title": "t",
                    "severity": "high",
                    "category": "ipc.exported",
                },
            ]
        )
        a = android_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None, runtime="redroid"
        )
        b = android_findings_to_binary_rows(
            payload, binary_id=bid, project_id=None, runtime="redroid"
        )
        self.assertEqual(a[0]["fingerprint"], b[0]["fingerprint"])


if __name__ == "__main__":
    unittest.main()
