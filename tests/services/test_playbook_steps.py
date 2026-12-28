"""Ticket 45a — step normalization + validation tests."""

from __future__ import annotations

import unittest

from tests.services._fixtures import _HERE, _load

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.playbook", _HERE / "shared/models/playbook.py")
_load("shared.services.playbook.steps", _HERE / "shared/services/playbook/steps.py")

import sys  # noqa: E402

steps_mod = sys.modules["shared.services.playbook.steps"]
normalize_step = steps_mod.normalize_step
normalize_steps = steps_mod.normalize_steps
StepValidationError = steps_mod.StepValidationError


class StepNormalization(unittest.TestCase):
    def test_marketplace_install_defaults_applied(self):
        out = normalize_step(
            {"kind": "marketplace_install", "config": {"slug": "strix"}}, idx=0
        )
        self.assertEqual(out["kind"], "marketplace_install")
        self.assertEqual(out["config"]["slug"], "strix")
        self.assertIs(out["config"]["skip_if_installed"], True)
        self.assertEqual(out["idx"], 0)

    def test_strix_source_requires_repo_url(self):
        with self.assertRaises(StepValidationError) as ctx:
            normalize_step(
                {"kind": "strix_source", "config": {"budget_usd": 1}}, idx=2
            )
        self.assertIn("source_repo_url", str(ctx.exception))
        self.assertIn("step 2", str(ctx.exception))

    def test_android_scan_runtime_default_is_redroid(self):
        out = normalize_step(
            {"kind": "android_scan", "config": {"sha256": "aa" * 32}}, idx=0
        )
        self.assertEqual(out["config"]["sha256"], "a" * 64)
        # No stub runtime exists; the default must be a runtime that
        # performs real analysis.
        self.assertEqual(out["config"]["runtime"], "redroid")
        self.assertEqual(out["config"]["frida_scripts"], [])

    def test_doctor_step_with_no_required_keys(self):
        out = normalize_step({"kind": "doctor", "config": {}}, idx=0)
        self.assertEqual(out["kind"], "doctor")
        self.assertEqual(out["config"]["intake_kind"], "target.url")

    def test_unknown_kind_raises(self):
        with self.assertRaises(StepValidationError):
            normalize_step({"kind": "nope", "config": {}}, idx=0)

    def test_non_dict_step_raises(self):
        with self.assertRaises(StepValidationError):
            normalize_step("not an object", idx=0)  # type: ignore[arg-type]

    def test_empty_required_treated_as_missing(self):
        # Empty string / None / empty list count as missing
        with self.assertRaises(StepValidationError):
            normalize_step(
                {"kind": "marketplace_install", "config": {"slug": ""}}, idx=0
            )

    def test_unknown_config_keys_dropped(self):
        out = normalize_step(
            {
                "kind": "marketplace_install",
                "config": {"slug": "strix", "mystery": "x"},
            },
            idx=0,
        )
        self.assertNotIn("mystery", out["config"])

    def test_normalize_steps_rejects_empty_list(self):
        with self.assertRaises(StepValidationError):
            normalize_steps([])

    def test_normalize_steps_rejects_oversize(self):
        with self.assertRaises(StepValidationError):
            normalize_steps([{"kind": "doctor", "config": {}}] * 51)

    def test_normalize_steps_assigns_idx(self):
        out = normalize_steps([
            {"kind": "doctor", "config": {}},
            {"kind": "marketplace_install", "config": {"slug": "strix"}},
        ])
        self.assertEqual(out[0]["idx"], 0)
        self.assertEqual(out[1]["idx"], 1)
        self.assertEqual(out[0]["kind"], "doctor")
        self.assertEqual(out[1]["kind"], "marketplace_install")


if __name__ == "__main__":
    unittest.main()
