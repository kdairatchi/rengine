"""Unit tests for Investigate `propose_capability_rerun` (ticket 19).

Exercises the allowlist gate, the evidence-ladder classifier, and the
end-to-end `propose_and_execute` flow against a fake CapabilityInvoker.
Pure Python — no DB, no reNgine stack.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
import unittest
from pathlib import Path


_HERE = Path(__file__).resolve().parents[2]


def _load():
    name = "capability_rerun_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name,
        _HERE / "api/app/services/investigate/capability_rerun.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class RerunPermitted(unittest.TestCase):
    def setUp(self) -> None:
        self.m = _load()
        self.CapabilitySpec = self.m.CapabilitySpec

    def test_shipped_safe_capability_is_permitted(self) -> None:
        spec = self.CapabilitySpec(
            name="zword_pe_imports",
            capability="read",
            destructive=False,
        )
        self.assertTrue(self.m.rerun_permitted(spec))

    def test_destructive_capability_is_refused_even_if_in_allowlist(self) -> None:
        spec = self.CapabilitySpec(
            name="zword_pe_imports",
            capability="read",
            destructive=True,
        )
        self.assertFalse(self.m.rerun_permitted(spec))

    def test_write_capability_is_refused(self) -> None:
        spec = self.CapabilitySpec(
            name="zword_pe_imports",
            capability="write",
            destructive=False,
        )
        self.assertFalse(self.m.rerun_permitted(spec))

    def test_launch_capability_is_refused(self) -> None:
        spec = self.CapabilitySpec(
            name="zword_pe_imports",
            capability="launch",
            destructive=False,
        )
        self.assertFalse(self.m.rerun_permitted(spec))

    def test_unlisted_capability_is_refused(self) -> None:
        spec = self.CapabilitySpec(
            name="zword_some_scary_new_command",
            capability="read",
            destructive=False,
        )
        self.assertFalse(self.m.rerun_permitted(spec))

    def test_operator_extra_allowlist_adds_coverage(self) -> None:
        spec = self.CapabilitySpec(
            name="rea_custom_adapter_x",
            capability="read",
            destructive=False,
        )
        self.assertFalse(self.m.rerun_permitted(spec))
        self.assertTrue(
            self.m.rerun_permitted(
                spec, extra_allowlist=frozenset({"rea_custom_adapter_x"})
            )
        )

    def test_safe_capability_set_covers_core_binary_reads(self) -> None:
        # Spot-check that the important ones are in the shipped allowlist.
        for name in (
            "zword_pe_imports",
            "zword_macho_commands",
            "zword_dex_classes",
            "rea_audit_release_exposure",
            "rea_decode_android_resources",
            "rea_analyze_javascript_application",
        ):
            self.assertIn(name, self.m.SAFE_RERUN_CAPABILITIES, name)


class ClassifyRerun(unittest.TestCase):
    def setUp(self) -> None:
        self.m = _load()

    def _orig(self, present=(), absence=()) -> object:
        return self.m.OriginalFindingSummary(
            template_id="rea.audit-release-exposure.pie_disabled",
            binary_sha256="a" * 64,
            marker_substrings=tuple(present),
            marker_absence_confirms=tuple(absence),
        )

    def test_marker_present_means_matches_original(self) -> None:
        verdict = self.m.classify_rerun(
            self._orig(present=("pie: off",)),
            "...\npie: off\ncanary: on\n...",
        )
        self.assertEqual(verdict, self.m.RerunEvidenceLadder.MATCHES_ORIGINAL)

    def test_absence_marker_present_means_contradicts(self) -> None:
        verdict = self.m.classify_rerun(
            self._orig(absence=("pie: on",)),
            "...\npie: on\n...",
        )
        self.assertEqual(verdict, self.m.RerunEvidenceLadder.CONTRADICTS_ORIGINAL)

    def test_no_markers_hit_is_inconclusive(self) -> None:
        verdict = self.m.classify_rerun(
            self._orig(present=("pie: off",)),
            "irrelevant output",
        )
        self.assertEqual(verdict, self.m.RerunEvidenceLadder.INCONCLUSIVE)

    def test_empty_stdout_is_inconclusive(self) -> None:
        verdict = self.m.classify_rerun(self._orig(present=("x",)), "")
        self.assertEqual(verdict, self.m.RerunEvidenceLadder.INCONCLUSIVE)


class ProposeAndExecute(unittest.TestCase):
    def setUp(self) -> None:
        self.m = _load()
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    def _catalog(self, specs: dict[str, "CapabilitySpec"]):
        return specs.get

    class _FakeInvoker:
        def __init__(self, return_tuple=(0, "", ""), known=("zword_pe_imports",)):
            self._return = return_tuple
            self._known = set(known)
            self.calls: list[tuple[str, dict]] = []

        def supports(self, name: str) -> bool:
            return name in self._known

        async def invoke(self, name: str, args: dict):
            self.calls.append((name, args))
            return self._return

    def test_safe_capability_path_classifies_matches(self) -> None:
        async def _test():
            specs = {
                "zword_pe_imports": self.m.CapabilitySpec(
                    name="zword_pe_imports",
                    capability="read",
                    destructive=False,
                ),
            }
            invoker = self._FakeInvoker(
                return_tuple=(0, "Import Name: LoadLibraryExA\n", "")
            )
            request = self.m.RerunRequest(
                capability_name="zword_pe_imports",
                args={"target": "elf:hash"},
                reason="verify import table is still present",
            )
            original = self.m.OriginalFindingSummary(
                template_id="t",
                binary_sha256="h",
                marker_substrings=("LoadLibraryExA",),
            )

            result = await self.m.propose_and_execute(
                request, original, self._catalog(specs), invoker
            )

            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.ladder, self.m.RerunEvidenceLadder.MATCHES_ORIGINAL)
            self.assertIn("confirms", result.note)
            self.assertEqual(invoker.calls, [("zword_pe_imports", {"target": "elf:hash"})])

        self._run(_test())

    def test_destructive_capability_raises_permission_error(self) -> None:
        async def _test():
            specs = {
                "zword_pe_imports": self.m.CapabilitySpec(
                    name="zword_pe_imports",
                    capability="read",
                    destructive=True,
                ),
            }
            request = self.m.RerunRequest(capability_name="zword_pe_imports", reason="x")
            original = self.m.OriginalFindingSummary(template_id="t", binary_sha256="h")
            with self.assertRaises(PermissionError):
                await self.m.propose_and_execute(
                    request, original, self._catalog(specs), self._FakeInvoker()
                )

        self._run(_test())

    def test_missing_catalog_entry_raises_permission_error(self) -> None:
        async def _test():
            request = self.m.RerunRequest(
                capability_name="never_registered", reason="x"
            )
            original = self.m.OriginalFindingSummary(template_id="t", binary_sha256="h")
            with self.assertRaises(PermissionError):
                await self.m.propose_and_execute(
                    request, original, self._catalog({}), self._FakeInvoker()
                )

        self._run(_test())

    def test_unsupported_by_invoker_raises_lookup_error(self) -> None:
        async def _test():
            specs = {
                "zword_pe_imports": self.m.CapabilitySpec(
                    name="zword_pe_imports",
                    capability="read",
                    destructive=False,
                ),
            }
            request = self.m.RerunRequest(capability_name="zword_pe_imports", reason="x")
            original = self.m.OriginalFindingSummary(template_id="t", binary_sha256="h")
            invoker = self._FakeInvoker(known=())  # knows nothing
            with self.assertRaises(LookupError):
                await self.m.propose_and_execute(
                    request, original, self._catalog(specs), invoker
                )

        self._run(_test())

    def test_contradicting_rerun_labels_false_positive_candidate(self) -> None:
        async def _test():
            specs = {
                "rea_audit_release_exposure": self.m.CapabilitySpec(
                    name="rea_audit_release_exposure",
                    capability="read",
                    destructive=False,
                ),
            }
            invoker = self._FakeInvoker(
                return_tuple=(0, "pie: on\ncanary: on\n", ""),
                known=("rea_audit_release_exposure",),
            )
            request = self.m.RerunRequest(
                capability_name="rea_audit_release_exposure",
                reason="verify PIE still off",
            )
            # original claimed PIE off; rerun shows PIE on → contradicts
            original = self.m.OriginalFindingSummary(
                template_id="rea.audit-release-exposure.pie_disabled",
                binary_sha256="h",
                marker_absence_confirms=("pie: on",),
            )
            result = await self.m.propose_and_execute(
                request, original, self._catalog(specs), invoker
            )
            self.assertEqual(
                result.ladder, self.m.RerunEvidenceLadder.CONTRADICTS_ORIGINAL
            )
            self.assertIn("contradicts", result.note)

        self._run(_test())


class ToolSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.m = _load()

    def test_tool_schema_has_required_fields(self) -> None:
        schema = self.m.RERUN_TOOL_SCHEMA
        self.assertEqual(schema["name"], "propose_capability_rerun")
        self.assertIn("capability_name", schema["parameters"]["required"])
        self.assertIn("reason", schema["parameters"]["required"])
        props = schema["parameters"]["properties"]
        for key in ("capability_name", "args", "comparison_sha256", "reason"):
            self.assertIn(key, props)


if __name__ == "__main__":
    unittest.main()
