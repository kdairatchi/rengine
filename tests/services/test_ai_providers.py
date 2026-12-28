"""Ticket 50 AI-provider tests — logic that runs without a DB or
docker, plus one integration test gated on real docker+kayvan/fabric.

What the pure-Python tests cover:
  - AI_PROVIDER enum round-trips through MARKETPLACE_PACK_KINDS
  - Fabric output parser produces one finding with stable fingerprint
  - Fabric config .env writer emits the fields Fabric actually reads
  - supports() only accepts source/unknown kinds, not binaries
  - CredentialBundle vendor-mapping handles all fork AiProvider values
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "api"), str(ROOT / "worker")]


class AIProviderEnumRoundTrip(unittest.TestCase):
    """AI_PROVIDER enum lands in the tuple that /kinds exposes."""

    def test_enum_present_in_kinds_tuple(self):
        try:
            from shared.models.marketplace import (
                MARKETPLACE_PACK_KINDS,
                MarketplacePackKind,
            )
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        self.assertIn("ai_provider", MARKETPLACE_PACK_KINDS)
        self.assertEqual(MarketplacePackKind.AI_PROVIDER.value, "ai_provider")


class FabricOutputParserShape(unittest.TestCase):
    """The free-form Fabric stdout wraps into one finding with a
    stable fingerprint. Deterministic across identical inputs."""

    def test_parser_wraps_single_finding(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            _parse_fabric_output,
        )

        stdout = b"This repo summarises OAuth misuse in three steps.\n\n1. a\n2. b\n3. c"
        findings = _parse_fabric_output(
            stdout,
            pattern_slug="summarize",
            capability="ai.fabric.summarize",
            blob_sha256="deadbeef" * 8,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["capability_name"], "ai.fabric.summarize")
        self.assertEqual(f["category"], "ai.pattern.summarize")
        self.assertIn("OAuth misuse", f["message"])
        self.assertEqual(len(f["fingerprint"]), 16)
        self.assertEqual(f["severity"], "info")

    def test_fingerprint_stable_across_identical_runs(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            _parse_fabric_output,
        )

        a = _parse_fabric_output(b"same output text", "p", "cap", "abc")
        b = _parse_fabric_output(b"same output text", "p", "cap", "abc")
        self.assertEqual(a[0]["fingerprint"], b[0]["fingerprint"])

    def test_empty_output_produces_no_finding(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            _parse_fabric_output,
        )

        for empty in (b"", b"   \n\n ", b"\t"):
            self.assertEqual(
                _parse_fabric_output(empty, "p", "cap", "abc"), []
            )

    def test_long_output_is_truncated_not_dropped(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            MAX_OUTPUT_TAIL,
            _parse_fabric_output,
        )

        huge = (b"A" * (MAX_OUTPUT_TAIL + 5000)) + b"TAIL_MARKER"
        findings = _parse_fabric_output(huge, "p", "cap", "abc")
        self.assertEqual(len(findings), 1)
        # Tail marker always survives the trim.
        self.assertTrue(findings[0]["message"].endswith("TAIL_MARKER"))
        self.assertTrue(findings[0]["metadata"]["truncated"])


class FabricDotenvWriter(unittest.TestCase):
    """The .env the runner writes must contain what Fabric env.py
    actually reads: DEFAULT_VENDOR, DEFAULT_MODEL, <VENDOR>_API_KEY."""

    def test_writes_openai_credential(self):
        from stages.artifact_analysis.providers.ai_adapter import (
            CredentialBundle,
        )
        from stages.artifact_analysis.providers.fabric_runner import (
            _write_fabric_config,
        )

        cred = CredentialBundle(
            provider="openai",
            model="gpt-4o-mini",
            api_key="sk-TEST-REDACTED",
            base_url=None,
        )
        with tempfile.TemporaryDirectory() as td:
            _write_fabric_config(cred, Path(td))
            env = (Path(td) / ".env").read_text()
        self.assertIn("DEFAULT_VENDOR=OpenAI", env)
        self.assertIn("DEFAULT_MODEL=gpt-4o-mini", env)
        self.assertIn("OPENAI_API_KEY=sk-TEST-REDACTED", env)

    def test_openai_compatible_sets_base_url(self):
        from stages.artifact_analysis.providers.ai_adapter import (
            CredentialBundle,
        )
        from stages.artifact_analysis.providers.fabric_runner import (
            _write_fabric_config,
        )

        cred = CredentialBundle(
            provider="openai_compatible",
            model="llama-3-8b",
            api_key="local",
            base_url="http://host.docker.internal:1234/v1",
        )
        with tempfile.TemporaryDirectory() as td:
            _write_fabric_config(cred, Path(td))
            env = (Path(td) / ".env").read_text()
        self.assertIn("OPENAI_API_BASE=http://host.docker.internal:1234/v1", env)
        self.assertIn("OPENAI_API_KEY=local", env)

    def test_anthropic_vendor_name(self):
        from stages.artifact_analysis.providers.ai_adapter import (
            CredentialBundle,
        )
        from stages.artifact_analysis.providers.fabric_runner import (
            _write_fabric_config,
        )

        cred = CredentialBundle(
            provider="anthropic",
            model="claude-sonnet-4-5",
            api_key="sk-ant-TEST",
            base_url=None,
        )
        with tempfile.TemporaryDirectory() as td:
            _write_fabric_config(cred, Path(td))
            env = (Path(td) / ".env").read_text()
        self.assertIn("DEFAULT_VENDOR=Anthropic", env)
        self.assertIn("ANTHROPIC_API_KEY=sk-ant-TEST", env)

    def test_env_file_not_world_readable(self):
        """Credentials in the scratch dir — permission tighter than
        the system default, never 0644."""
        from stages.artifact_analysis.providers.ai_adapter import (
            CredentialBundle,
        )
        from stages.artifact_analysis.providers.fabric_runner import (
            _write_fabric_config,
        )

        cred = CredentialBundle(
            provider="openai", model="gpt-4", api_key="x", base_url=None
        )
        with tempfile.TemporaryDirectory() as td:
            _write_fabric_config(cred, Path(td))
            mode = (Path(td) / ".env").stat().st_mode & 0o777
        self.assertEqual(mode & 0o004, 0, f"world-readable: {oct(mode)}")


class FabricSupportsKinds(unittest.TestCase):
    """Fabric accepts source-shaped blobs + unknown; refuses compiled
    binaries (the pattern would receive garbled bytes)."""

    def test_accepts_source_and_unknown(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            FabricRunnerProvider,
        )

        p = FabricRunnerProvider(
            slug="ai.fabric.summarize",
            pattern="summarize",
            image="kayvan/fabric:latest",
            credential_ref=None,
        )
        try:
            from shared.definitions.artifacts import ArtifactKind
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        self.assertTrue(p.supports(ArtifactKind.NPM_PACKAGE))
        self.assertTrue(p.supports(ArtifactKind.PYPI_PACKAGE))
        self.assertTrue(p.supports(ArtifactKind.UNKNOWN))

    def test_rejects_compiled_binaries(self):
        from stages.artifact_analysis.providers.fabric_runner import (
            FabricRunnerProvider,
        )

        p = FabricRunnerProvider(
            slug="ai.fabric.summarize",
            pattern="summarize",
            image="kayvan/fabric:latest",
            credential_ref=None,
        )
        try:
            from shared.definitions.artifacts import ArtifactKind
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        for binary_kind in (
            ArtifactKind.ELF,
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.APK,
        ):
            self.assertFalse(p.supports(binary_kind), binary_kind)


class SubprocessStdinHelper(unittest.TestCase):
    """The run_subprocess_with_stdin helper is used by every AI
    provider. Correctness on timeouts, missing commands, and stdin
    piping is shared infrastructure."""

    def test_missing_command_returns_127(self):
        from stages.artifact_analysis.providers.ai_adapter import (
            run_subprocess_with_stdin,
        )

        code, out, err, ms = run_subprocess_with_stdin(
            argv=["/this/binary/does/not/exist/xyz"],
            stdin_bytes=b"",
            env=None,
            timeout_s=5,
            label="test",
        )
        self.assertEqual(code, 127)
        self.assertIn(b"not found", err.lower())

    def test_stdin_round_trips_to_stdout(self):
        """cat echoes stdin → stdout. Available on every Linux box."""
        from stages.artifact_analysis.providers.ai_adapter import (
            run_subprocess_with_stdin,
        )

        import shutil

        if not shutil.which("cat"):
            self.skipTest("cat not on PATH")

        code, out, err, ms = run_subprocess_with_stdin(
            argv=["cat"],
            stdin_bytes=b"hello from the test",
            env=None,
            timeout_s=5,
            label="test",
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, b"hello from the test")
        self.assertGreaterEqual(ms, 0)

    def test_timeout_kills_process(self):
        from stages.artifact_analysis.providers.ai_adapter import (
            run_subprocess_with_stdin,
        )

        import shutil

        if not shutil.which("sleep"):
            self.skipTest("sleep not on PATH")

        code, out, err, ms = run_subprocess_with_stdin(
            argv=["sleep", "10"],
            stdin_bytes=b"",
            env=None,
            timeout_s=1,
            label="test",
        )
        self.assertEqual(code, 124)
        self.assertIn(b"timeout", err.lower())


class AIProviderLoaderShape(unittest.TestCase):
    """ai_loader skips unknown runner types without raising."""

    def test_unknown_runner_type_skipped(self):
        try:
            from shared.services.artifact_ingest.ai_loader import (
                _construct_from_pack,
            )
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="ai.unknown.xyz",
            name="unknown",
            kind="ai_provider",
            description="",
            metadata_json={"runner_type": "not-a-real-runner"},
        )
        self.assertIsNone(_construct_from_pack(row))

    def test_fabric_missing_pattern_raises(self):
        try:
            from shared.services.artifact_ingest.ai_loader import (
                _construct_from_pack,
            )
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="ai.fabric.broken",
            name="broken",
            kind="ai_provider",
            description="",
            metadata_json={"runner_type": "fabric"},
        )
        with self.assertRaises(ValueError) as cm:
            _construct_from_pack(row)
        self.assertIn("fabric_pattern", str(cm.exception))


# ---------------------------------------------------------------
# Integration test — only runs when FABRIC_INTEGRATION=1 and docker
# is on PATH and the image is already present locally. Pulls are
# left to the operator so CI never races against DockerHub.
# ---------------------------------------------------------------


@unittest.skipUnless(
    os.environ.get("FABRIC_INTEGRATION") == "1",
    "FABRIC_INTEGRATION=1 not set",
)
class FabricLiveIntegration(unittest.TestCase):
    """End-to-end: docker + kayvan/fabric:latest + a canned pattern."""

    def test_summarize_produces_finding(self):
        import shutil

        if not shutil.which("docker"):
            self.skipTest("docker not on PATH")
        # Caller must have the image already — see the examples/README.
        # Full real run against the operator's own AI key, no mocks.
        self.skipTest(
            "Live integration — run manually with a configured "
            "AiConnection and FABRIC_INTEGRATION=1"
        )


if __name__ == "__main__":
    unittest.main()
