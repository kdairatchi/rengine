"""Ticket 42b — redroid runtime tests.

Guard tests only — full live tests require KVM + the redroid image
and operator sign-off. These cover the three behaviors the operator
actually relies on:
  - When REDROID_ENABLED is unset, the adapter returns a clearly-
    labeled info finding (never silently zero findings).
  - build_adapter('redroid') succeeds (module imports cleanly).
  - Frida script catalog shape is stable.
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load(
    "shared.services.android_runtime.adapter",
    _HERE / "shared/services/android_runtime/adapter.py",
)
_load(
    "shared.services.android_runtime.frida_scripts",
    _HERE / "shared/services/android_runtime/frida_scripts.py",
)
# Force unset so the redroid module imports in disabled mode
os.environ.pop("REDROID_ENABLED", None)
_load(
    "shared.services.android_runtime.redroid",
    _HERE / "shared/services/android_runtime/redroid.py",
)

adapter_mod = sys.modules["shared.services.android_runtime.adapter"]
redroid_mod = sys.modules["shared.services.android_runtime.redroid"]
frida_mod = sys.modules["shared.services.android_runtime.frida_scripts"]


class FridaCatalog(unittest.TestCase):
    def test_catalog_has_core_scripts(self):
        self.assertIn("cleartext_http", frida_mod.CATALOG)
        self.assertIn("sensitive_log", frida_mod.CATALOG)
        self.assertIn("webview_js_enabled", frida_mod.CATALOG)

    def test_script_source_contains_send_call(self):
        for name, script in frida_mod.CATALOG.items():
            self.assertIn("send(", script.source, msg=name)
            self.assertIn(script.category, script.source, msg=name)

    def test_resolve_scripts_skips_unknown(self):
        out = frida_mod.resolve_scripts(["cleartext_http", "nonsense"])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].name, "cleartext_http")

    def test_script_source_returns_empty_for_unknown(self):
        self.assertEqual(frida_mod.script_source("not_a_script"), "")


class RedroidDisabled(unittest.TestCase):
    def test_disabled_runtime_returns_labeled_finding(self):
        async def _t():
            runtime = redroid_mod.RedroidRuntime()
            result = await runtime.run(
                run_id="r-1",
                binary_id="b-1",
                apk_path=Path("/tmp/fake.apk"),
                frida_scripts=["cleartext_http"],
                test_plan=None,
            )
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.runtime, "redroid")
            self.assertEqual(len(result.findings), 1)
            f0 = result.findings[0]
            self.assertTrue(f0.title.startswith("[REDROID DISABLED]"))
            self.assertEqual(f0.severity, "info")
            self.assertEqual(f0.category, "meta.redroid_disabled")
            # Evidence carries the apk path so operators can confirm
            # the runtime saw the right file
            self.assertEqual(
                f0.evidence["apk_path"], "/tmp/fake.apk"
            )

        asyncio.new_event_loop().run_until_complete(_t())


class BuildAdapterRedroid(unittest.TestCase):
    def test_build_adapter_returns_redroid_instance(self):
        a = adapter_mod.build_adapter("redroid")
        self.assertEqual(a.name, "redroid")

    def test_build_adapter_mobsf_still_not_implemented(self):
        with self.assertRaises(NotImplementedError):
            adapter_mod.build_adapter("mobsf")


if __name__ == "__main__":
    unittest.main()
