"""Tests for ticket 19b's worker execution path."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path

from tests.services._fixtures import bootstrap  # noqa: E402

bootstrap()

_HERE = Path(__file__).resolve().parents[2]


def _load(fq: str, path: Path):
    if fq in sys.modules:
        return sys.modules[fq]
    parts = fq.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[:i])
        if parent not in sys.modules:
            pkg = types.ModuleType(parent)
            pkg.__path__ = [str(_HERE / Path(*parts[:i]))]
            sys.modules[parent] = pkg
    spec = importlib.util.spec_from_file_location(fq, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[fq] = mod
    spec.loader.exec_module(mod)
    return mod


# capability_rerun must be loaded under its canonical name so the
# rerun_executor module can `from app.services.investigate.capability_rerun
# import …` and find it in sys.modules.
_load(
    "app.services.investigate.capability_rerun",
    _HERE / "api/app/services/investigate/capability_rerun.py",
)
rx = _load(
    "app.services.investigate.rerun_executor",
    _HERE / "api/app/services/investigate/rerun_executor.py",
)
cap_rerun = sys.modules["app.services.investigate.capability_rerun"]


class SummaryFromTemplate(unittest.TestCase):
    def test_known_template_has_markers(self) -> None:
        summary = rx.summary_from_template("fork.elf.pie_disabled", "x" * 64)
        self.assertEqual(summary.template_id, "fork.elf.pie_disabled")
        self.assertTrue(len(summary.marker_substrings) > 0)

    def test_unknown_template_falls_back_to_empty_markers(self) -> None:
        summary = rx.summary_from_template("completely.unknown", "x" * 64)
        self.assertEqual(summary.marker_substrings, ())
        self.assertEqual(summary.marker_absence_confirms, ())


class CatalogLookup(unittest.TestCase):
    def test_known_capability_resolves_to_read_spec(self) -> None:
        spec = rx.catalog_lookup("rea_audit_release_exposure")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.capability, "read")
        self.assertFalse(spec.destructive)

    def test_unknown_capability_returns_none(self) -> None:
        self.assertIsNone(rx.catalog_lookup("not_a_real_capability"))


class SubprocessInvoker(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.bindir = Path(self.tmp.name)
        self.orig_path = os.environ.get("PATH", "")

    def tearDown(self) -> None:
        os.environ["PATH"] = self.orig_path
        self.tmp.cleanup()

    def _install(self, name: str, payload: str, exit_code: int = 0) -> None:
        fake = self.bindir / name
        safe_payload = payload.replace("'", r"'\''")
        fake.write_text(
            f"#!/bin/sh\nprintf '%s' '{safe_payload}'\nexit {exit_code}\n"
        )
        fake.chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"

    def test_supports_known_and_installed_only(self) -> None:
        invoker = rx.SubprocessCapabilityInvoker("/dev/null")
        # Not installed → not supported
        os.environ["PATH"] = ""
        self.assertFalse(invoker.supports("rea_audit_release_exposure"))
        # Install fake → supported
        self._install("rea", '{"ok": true}')
        self.assertTrue(invoker.supports("rea_audit_release_exposure"))

    def test_unknown_capability_is_not_supported(self) -> None:
        self._install("rea", "{}")
        invoker = rx.SubprocessCapabilityInvoker("/dev/null")
        self.assertFalse(invoker.supports("bogus_capability"))

    def test_invoke_rea_appends_format_json(self) -> None:
        # Fake rea writes its own argv so we can verify the call shape
        self.bindir.joinpath("rea").write_text(
            '#!/bin/sh\nprintf "%s " "$@"\nexit 0\n'
        )
        self.bindir.joinpath("rea").chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"
        invoker = rx.SubprocessCapabilityInvoker("/path/to/blob")
        rc, stdout, _ = asyncio.run(
            invoker.invoke("rea_audit_release_exposure", {})
        )
        self.assertEqual(rc, 0)
        self.assertIn("audit-release-exposure", stdout)
        self.assertIn("/path/to/blob", stdout)
        self.assertIn("--format", stdout)
        self.assertIn("json", stdout)

    def test_invoke_zword_does_not_append_format_json(self) -> None:
        self.bindir.joinpath("zword").write_text(
            '#!/bin/sh\nprintf "%s " "$@"\nexit 0\n'
        )
        self.bindir.joinpath("zword").chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"
        invoker = rx.SubprocessCapabilityInvoker("/path/to/blob")
        rc, stdout, _ = asyncio.run(invoker.invoke("zword_pe_imports", {}))
        self.assertEqual(rc, 0)
        self.assertIn("pe", stdout)
        self.assertIn("imports", stdout)
        self.assertNotIn("--format", stdout)

    def test_invoke_missing_binary_raises_lookup_error(self) -> None:
        invoker = rx.SubprocessCapabilityInvoker("/dev/null")
        os.environ["PATH"] = ""
        with self.assertRaises(LookupError):
            asyncio.run(invoker.invoke("rea_audit_release_exposure", {}))

    def test_invoke_unknown_capability_raises_lookup_error(self) -> None:
        self._install("rea", "{}")
        invoker = rx.SubprocessCapabilityInvoker("/dev/null")
        with self.assertRaises(LookupError):
            asyncio.run(invoker.invoke("bogus_x", {}))


class ExecuteCapabilityRerun(unittest.TestCase):
    """End-to-end — real subprocess, fake rea, classification + result."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.bindir = Path(self.tmp.name) / "bin"
        self.blob_dir = Path(self.tmp.name) / "blobs"
        self.bindir.mkdir()
        self.blob_dir.mkdir()
        self.blob = self.blob_dir / "blob"
        self.blob.write_bytes(b"fake blob")
        self.orig_path = os.environ.get("PATH", "")

    def tearDown(self) -> None:
        os.environ["PATH"] = self.orig_path
        self.tmp.cleanup()

    def _install_fake_rea(self, stdout: str, exit_code: int = 0) -> None:
        fake = self.bindir / "rea"
        safe = stdout.replace("'", r"'\''")
        fake.write_text(f"#!/bin/sh\nprintf '%s' '{safe}'\nexit {exit_code}\n")
        fake.chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"

    def test_matches_original_ladder_when_rerun_confirms(self) -> None:
        # Original: pie_disabled. Fake rea stdout says native.hardening exposed.
        self._install_fake_rea(
            '{"normalized_result":{"checks":[{"id":"native.hardening","status":"exposed"}]}}'
        )
        result = asyncio.run(
            rx.execute_capability_rerun(
                plan_id="plan-1",
                capability_name="rea_audit_release_exposure",
                original_template_id="fork.elf.pie_disabled",
                binary_sha256="a" * 64,
                binary_blob_path=str(self.blob),
            )
        )
        self.assertEqual(result.ladder, cap_rerun.RerunEvidenceLadder.MATCHES_ORIGINAL)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("confirms", result.note)
        self.assertEqual(result.capability_name, "rea_audit_release_exposure")

    def test_contradicts_original_ladder_when_rerun_shows_mitigated(self) -> None:
        # Original: pie_disabled. Fake rea stdout shows not_observed.
        self._install_fake_rea(
            '{"normalized_result":{"checks":[{"id":"native.hardening","status":"not_observed"}]}}'
        )
        result = asyncio.run(
            rx.execute_capability_rerun(
                plan_id="plan-2",
                capability_name="rea_audit_release_exposure",
                original_template_id="fork.elf.pie_disabled",
                binary_sha256="b" * 64,
                binary_blob_path=str(self.blob),
            )
        )
        self.assertEqual(
            result.ladder, cap_rerun.RerunEvidenceLadder.CONTRADICTS_ORIGINAL
        )
        self.assertIn("contradicts", result.note)

    def test_inconclusive_when_markers_dont_match(self) -> None:
        self._install_fake_rea('{"normalized_result":{"checks":[]}}')
        result = asyncio.run(
            rx.execute_capability_rerun(
                plan_id="plan-3",
                capability_name="rea_audit_release_exposure",
                original_template_id="fork.elf.pie_disabled",
                binary_sha256="c" * 64,
                binary_blob_path=str(self.blob),
            )
        )
        self.assertEqual(result.ladder, cap_rerun.RerunEvidenceLadder.INCONCLUSIVE)

    def test_missing_blob_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            asyncio.run(
                rx.execute_capability_rerun(
                    plan_id="plan-4",
                    capability_name="rea_audit_release_exposure",
                    original_template_id="fork.elf.pie_disabled",
                    binary_sha256="d" * 64,
                    binary_blob_path="/nonexistent/path",
                )
            )

    def test_unknown_capability_raises_permission_error(self) -> None:
        self._install_fake_rea("{}")
        with self.assertRaises(PermissionError):
            asyncio.run(
                rx.execute_capability_rerun(
                    plan_id="plan-5",
                    capability_name="not_in_catalog_xyz",
                    original_template_id="fork.elf.pie_disabled",
                    binary_sha256="e" * 64,
                    binary_blob_path=str(self.blob),
                )
            )


if __name__ == "__main__":
    unittest.main()
