"""Tests for ScanContext.per_tool_command_overrides shape validator."""

from __future__ import annotations

import unittest

from fastapi import HTTPException

from api.app.services.scan_context import (
    _MAX_COMMAND_OVERRIDE_BYTES,
    _validate_per_tool_commands,
)


class PerToolCommandOverridesValidatorTests(unittest.TestCase):
    def test_empty_dict_is_valid(self):
        _validate_per_tool_commands({})

    def test_none_is_valid(self):
        _validate_per_tool_commands(None)

    def test_well_shaped_entry_is_valid(self):
        _validate_per_tool_commands(
            {
                "zword.strings_hygiene": {
                    "extra_queries": [
                        {
                            "query": "AKIA",
                            "encoding": "ascii",
                            "template_id": "zword.strings.aws_access_key",
                            "severity": "HIGH",
                            "post_filter_re": r"\bAKIA[0-9A-Z]{16}\b",
                            "description": "AWS access-key id literal",
                            "cwe_ids": ["CWE-798"],
                        }
                    ]
                }
            }
        )

    def test_unknown_capability_name_is_allowed(self):
        """Unknown capability_names are allowed so operators can stage knobs
        ahead of a provider that reads them."""
        _validate_per_tool_commands({"future.provider.not.yet.wired": {"knob": 1}})

    def test_non_string_key_rejected(self):
        with self.assertRaises(HTTPException) as cm:
            _validate_per_tool_commands({123: {"knob": 1}})
        self.assertEqual(cm.exception.status_code, 400)

    def test_empty_string_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_per_tool_commands({"": {"knob": 1}})

    def test_null_byte_in_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_per_tool_commands({"zword\x00bad": {"knob": 1}})

    def test_slash_in_key_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_per_tool_commands({"../etc/passwd": {"knob": 1}})

    def test_non_dict_value_rejected(self):
        with self.assertRaises(HTTPException) as cm:
            _validate_per_tool_commands({"zword.strings_hygiene": "not a dict"})
        self.assertIn("provider-specific knobs", cm.exception.detail)

    def test_list_value_rejected(self):
        with self.assertRaises(HTTPException):
            _validate_per_tool_commands({"zword.strings_hygiene": [1, 2, 3]})

    def test_oversized_blob_rejected(self):
        """A single capability's knobs may not exceed the byte cap."""
        huge_payload = {"blob": "A" * (_MAX_COMMAND_OVERRIDE_BYTES + 1000)}
        with self.assertRaises(HTTPException) as cm:
            _validate_per_tool_commands({"zword.strings_hygiene": huge_payload})
        self.assertIn("exceeds", cm.exception.detail)

    def test_non_json_serializable_rejected(self):
        class Opaque:
            pass

        with self.assertRaises(HTTPException) as cm:
            _validate_per_tool_commands({"zword.strings_hygiene": {"x": Opaque()}})
        self.assertIn("not JSON-serializable", cm.exception.detail)


class ExtraQueriesFromScanCtxTests(unittest.TestCase):
    """Smoke tests for the zword.strings_hygiene extra_queries reader."""

    def test_extra_queries_pulled_from_dict_scan_ctx(self):
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            _extra_specs_from_scan_ctx,
        )

        scan_ctx = {
            "per_tool_command_overrides": {
                "zword.strings_hygiene": {
                    "extra_queries": [
                        {
                            "query": "AKIA",
                            "encoding": "ascii",
                            "template_id": "zword.strings.aws_access_key",
                            "severity": "HIGH",
                            "post_filter_re": r"\bAKIA[0-9A-Z]{16}\b",
                            "description": "AWS access-key id literal",
                            "cwe_ids": ["CWE-798"],
                        }
                    ]
                }
            }
        }
        specs = _extra_specs_from_scan_ctx(scan_ctx)
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0]["query"], "AKIA")
        self.assertEqual(specs[0]["severity"], "HIGH")
        self.assertEqual(specs[0]["cwe_ids"], ("CWE-798",))
        # post_filter_re must be compiled, not left as a string
        self.assertTrue(hasattr(specs[0]["post_filter_re"], "search"))

    def test_none_scan_ctx_returns_empty(self):
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            _extra_specs_from_scan_ctx,
        )

        self.assertEqual(_extra_specs_from_scan_ctx(None), ())

    def test_missing_required_key_entry_is_skipped(self):
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            _extra_specs_from_scan_ctx,
        )

        scan_ctx = {
            "per_tool_command_overrides": {
                "zword.strings_hygiene": {
                    "extra_queries": [
                        {"query": "AKIA"},  # missing most fields
                        {
                            "query": "ghp_",
                            "encoding": "ascii",
                            "template_id": "zword.strings.github_token",
                            "severity": "HIGH",
                            "post_filter_re": r"ghp_[A-Za-z0-9]{36}",
                            "description": "GitHub PAT literal",
                        },
                    ]
                }
            }
        }
        specs = _extra_specs_from_scan_ctx(scan_ctx)
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0]["query"], "ghp_")

    def test_bad_regex_entry_is_skipped(self):
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            _extra_specs_from_scan_ctx,
        )

        scan_ctx = {
            "per_tool_command_overrides": {
                "zword.strings_hygiene": {
                    "extra_queries": [
                        {
                            "query": "x",
                            "encoding": "ascii",
                            "template_id": "t",
                            "severity": "LOW",
                            "post_filter_re": "([unterminated",
                            "description": "bad regex",
                        }
                    ]
                }
            }
        }
        self.assertEqual(_extra_specs_from_scan_ctx(scan_ctx), ())

    def test_extra_queries_hard_capped(self):
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            _MAX_EXTRA_QUERIES,
            _extra_specs_from_scan_ctx,
        )

        many = [
            {
                "query": f"q{i}",
                "encoding": "ascii",
                "template_id": f"t{i}",
                "severity": "LOW",
                "post_filter_re": "x",
                "description": "d",
            }
            for i in range(_MAX_EXTRA_QUERIES + 10)
        ]
        scan_ctx = {
            "per_tool_command_overrides": {
                "zword.strings_hygiene": {"extra_queries": many}
            }
        }
        specs = _extra_specs_from_scan_ctx(scan_ctx)
        self.assertEqual(len(specs), _MAX_EXTRA_QUERIES)


if __name__ == "__main__":
    unittest.main()
