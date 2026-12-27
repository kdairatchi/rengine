"""Tests for the real rea release-exposure provider.

Three layers:
1. _finding_from_check — pure function, exhaustive
2. _invoke_rea — subprocess invocation with a fake `rea` on PATH
3. Live integration — @skipUnless(shutil.which("rea")) against /bin/true
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests.services._fixtures import bootstrap  # noqa: E402

bootstrap()

import importlib.util  # noqa: E402
import sys  # noqa: E402

_HERE = Path(__file__).resolve().parents[2]


def _load(fq: str, path: Path):
    if fq in sys.modules:
        return sys.modules[fq]
    import types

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


rea_mod = _load(
    "stages.artifact_analysis.providers.rea_release_exposure",
    _HERE / "stages/artifact_analysis/providers/rea_release_exposure.py",
)

ArtifactKind = sys.modules["shared.definitions.artifacts"].ArtifactKind
IngestedBlob = sys.modules["shared.services.artifact_ingest.base"].IngestedBlob


class FindingFromCheck(unittest.TestCase):
    def test_exposed_check_becomes_finding(self) -> None:
        check = {
            "id": "native.hardening",
            "status": "exposed",
            "severity": "medium",
            "confidence": "observed",
            "observation": {"counts": {"assessed": 1}},
            "remediation": "Enable PIE, stack canary, NX, RELRO.",
            "locations": [{"kind": "artifact-path", "path": "/x"}],
        }
        f = rea_mod._finding_from_check("deadbeef", check)
        self.assertIsNotNone(f)
        self.assertEqual(f.template_id, "rea.native.hardening")
        self.assertEqual(f.severity, "MEDIUM")
        self.assertEqual(f.matched_at, "rea://deadbeef/native.hardening")
        self.assertIn("CWE-693", f.cwe_ids)
        self.assertEqual(f.evidence["rea_check_id"], "native.hardening")

    def test_not_exposed_check_returns_none(self) -> None:
        for status in ("not_observed", "unknown", "not_assessed"):
            check = {
                "id": "native.hardening",
                "status": status,
                "severity": None,
            }
            self.assertIsNone(rea_mod._finding_from_check("x", check))

    def test_severity_map_handles_null_and_info(self) -> None:
        for raw, expected in (("high", "HIGH"), ("info", "LOW"), (None, "LOW")):
            check = {"id": "x.y", "status": "exposed", "severity": raw}
            f = rea_mod._finding_from_check("s", check)
            self.assertEqual(f.severity, expected)

    def test_unknown_check_id_has_empty_cwes_not_error(self) -> None:
        check = {"id": "brand.new.check", "status": "exposed", "severity": "low"}
        f = rea_mod._finding_from_check("s", check)
        self.assertIsNotNone(f)
        self.assertEqual(f.cwe_ids, ())


class InvokeReaWithFake(unittest.TestCase):
    """Install a fake `rea` on PATH and verify subprocess parse."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.bindir = Path(self.tmp.name)
        self.orig_path = os.environ.get("PATH", "")

    def tearDown(self) -> None:
        os.environ["PATH"] = self.orig_path
        self.tmp.cleanup()

    def _install_fake(self, payload: dict, exit_code: int = 0) -> None:
        fake = self.bindir / "rea"
        payload_json = json.dumps(payload).replace("'", r"'\''")
        script = textwrap.dedent(
            f"""\
            #!/bin/sh
            printf '%s' '{payload_json}'
            exit {exit_code}
            """
        )
        fake.write_text(script)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"

    def test_parses_checks_from_fake_rea(self) -> None:
        payload = {
            "normalized_result": {
                "checks": [
                    {
                        "id": "native.hardening",
                        "status": "exposed",
                        "severity": "medium",
                        "confidence": "observed",
                        "observation": {},
                        "remediation": "harden it",
                    },
                    {
                        "id": "packaging.extractable_payload",
                        "status": "not_observed",
                        "severity": None,
                    },
                ]
            }
        }
        self._install_fake(payload)
        result = asyncio.run(rea_mod._invoke_rea("/bin/true"))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.checks), 2)
        self.assertEqual(result.checks[0]["id"], "native.hardening")

    def test_missing_rea_returns_empty_checks(self) -> None:
        # No fake installed → shutil.which returns None
        os.environ["PATH"] = str(self.bindir)  # empty dir only
        result = asyncio.run(rea_mod._invoke_rea("/bin/true"))
        self.assertEqual(result.returncode, 127)
        self.assertEqual(result.checks, ())

    def test_non_json_stdout_returns_empty_checks(self) -> None:
        fake = self.bindir / "rea"
        fake.write_text("#!/bin/sh\necho 'not json'\nexit 2\n")
        fake.chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"
        result = asyncio.run(rea_mod._invoke_rea("/bin/true"))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.checks, ())


class ProviderEndToEndWithFake(unittest.TestCase):
    """Full provider → ArtifactFinding roundtrip using a fake rea."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.bindir = Path(self.tmp.name)
        self.orig_path = os.environ.get("PATH", "")

    def tearDown(self) -> None:
        os.environ["PATH"] = self.orig_path
        self.tmp.cleanup()

    def test_provider_emits_one_finding_per_exposed_check(self) -> None:
        payload = {
            "normalized_result": {
                "checks": [
                    {
                        "id": "native.hardening",
                        "status": "exposed",
                        "severity": "medium",
                        "remediation": "enable PIE",
                    },
                    {
                        "id": "native.debug_companions",
                        "status": "exposed",
                        "severity": "low",
                        "remediation": "drop PDB",
                    },
                    {
                        "id": "packaging.extractable_payload",
                        "status": "not_observed",
                        "severity": None,
                    },
                ]
            }
        }
        fake = self.bindir / "rea"
        payload_json = json.dumps(payload).replace("'", r"'\''")
        fake.write_text(
            f"#!/bin/sh\nprintf '%s' '{payload_json}'\nexit 0\n"
        )
        fake.chmod(0o755)
        os.environ["PATH"] = f"{self.bindir}:{self.orig_path}"

        provider = rea_mod.ReaReleaseExposureProvider()
        blob = IngestedBlob(
            path=Path("/bin/true"), sha256="a" * 64, origin="test", size=0
        )
        findings = provider.run(blob, None)
        ids = {f.template_id for f in findings}
        self.assertEqual(ids, {"rea.native.hardening", "rea.native.debug_companions"})

    def test_provider_supports_elf_pe_macho_apk(self) -> None:
        provider = rea_mod.ReaReleaseExposureProvider()
        for kind in (
            ArtifactKind.ELF,
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.APK,
        ):
            self.assertTrue(provider.supports(kind), kind)


@unittest.skipUnless(shutil.which("rea"), "rea not installed on this host")
class LiveIntegration(unittest.TestCase):
    """Real rea binary against /bin/true (standard glibc static ELF)."""

    def test_runs_against_bin_true(self) -> None:
        provider = rea_mod.ReaReleaseExposureProvider()
        blob = IngestedBlob(
            path=Path("/bin/true"),
            sha256="unknown",  # rea computes its own; we just need a value
            origin="live",
            size=Path("/bin/true").stat().st_size,
        )
        findings = provider.run(blob, None)
        # /bin/true is well-hardened by the distro, so we may get 0 findings.
        # What we assert is that the provider didn't crash and returned a list.
        self.assertIsInstance(findings, list)
        # Every finding must carry the required ArtifactFinding shape.
        for f in findings:
            self.assertTrue(f.template_id.startswith("rea."))
            self.assertIn(f.severity, ("LOW", "MEDIUM", "HIGH", "CRITICAL"))


if __name__ == "__main__":
    unittest.main()
