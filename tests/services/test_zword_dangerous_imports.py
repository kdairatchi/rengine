"""Unit tests for the zword dangerous-imports provider.

Covers the finding builder and the kind-support matrix. The subprocess
chain (import → page symbols) is exercised in integration.
"""

from __future__ import annotations

import unittest

from stages.artifact_analysis.providers.zword_dangerous_imports import (
    _CATALOG_BY_NAME,
    _ImportHit,
    _finding,
)


class Catalog(unittest.TestCase):
    """Honesty rules on the catalog — a rule change here is a severity
    change on every binary this provider has ever scanned, so be loud."""

    def test_no_critical_or_high_floor(self):
        """Imports alone cannot justify HIGH/CRITICAL — reachability is
        what the operator proves during triage. This test guards against
        a well-meaning bump that would collectively overclaim."""
        allowed = {"MEDIUM", "LOW", "INFO"}
        for name, (severity, _, _, _) in _CATALOG_BY_NAME.items():
            self.assertIn(severity, allowed, f"{name}: {severity}")

    def test_command_exec_family_is_medium(self):
        for name in ("system", "popen", "execv", "execve", "execvp", "WinExec"):
            self.assertIn(name, _CATALOG_BY_NAME, name)
            self.assertEqual(_CATALOG_BY_NAME[name][0], "MEDIUM", name)

    def test_unsafe_string_ops_are_medium(self):
        for name in ("strcpy", "strcat", "sprintf", "gets"):
            self.assertEqual(_CATALOG_BY_NAME[name][0], "MEDIUM", name)

    def test_weak_crypto_is_low_not_medium(self):
        """Weak crypto imports are advisory, not exploitable on sight."""
        for name in ("MD5_Init", "SHA1_Init", "DES_set_key", "rand"):
            self.assertEqual(_CATALOG_BY_NAME[name][0], "LOW", name)

    def test_privilege_signals_are_info(self):
        for name in ("setuid", "chmod", "ptrace"):
            self.assertEqual(_CATALOG_BY_NAME[name][0], "INFO", name)


class FindingBuilder(unittest.TestCase):
    def test_known_symbol_builds_finding_with_section_and_slot(self):
        hit = _ImportHit(
            name="system",
            section=".rela.plt",
            slot_address=0xB54320,
            entry_file_offset=0x3938,
        )
        f = _finding("a" * 64, hit)
        self.assertIsNotNone(f)
        self.assertEqual(f.severity, "MEDIUM")
        self.assertEqual(f.template_id, "zword.dangerous_imports.cmd_exec_system")
        self.assertIn(".rela.plt", f.matched_at)
        self.assertIn("0xb54320", f.matched_at)
        self.assertIn("CWE-78", f.cwe_ids)
        self.assertEqual(f.evidence["symbol"], "system")
        self.assertIn("pivot_hint", f.evidence)
        # Chain hint names the next zword step — the whole point of this
        # provider is to feed xrefs/decompile for operator reachability
        # proof.
        self.assertIn("zword xrefs system", f.evidence["pivot_hint"])

    def test_unknown_symbol_returns_none(self):
        hit = _ImportHit(
            name="printf",  # intentionally not in the catalog
            section=".rela.plt",
            slot_address=0x401000,
            entry_file_offset=0,
        )
        self.assertIsNone(_finding("x" * 64, hit))

    def test_missing_slot_renders_hyphen(self):
        hit = _ImportHit(
            name="dlopen",
            section=None,
            slot_address=None,
            entry_file_offset=None,
        )
        f = _finding("y" * 64, hit)
        self.assertIsNotNone(f)
        self.assertIn("@-:-", f.matched_at)
        self.assertEqual(f.severity, "LOW")  # dlopen is LOW, not MEDIUM

    def test_pe_unicode_variants_both_covered(self):
        a = _finding("z" * 64, _ImportHit("LoadLibraryA", None, None, None))
        w = _finding("z" * 64, _ImportHit("LoadLibraryW", None, None, None))
        self.assertIsNotNone(a)
        self.assertIsNotNone(w)
        self.assertNotEqual(a.template_id, w.template_id)
        self.assertEqual(a.severity, "LOW")
        self.assertEqual(w.severity, "LOW")


class SupportsMatrix(unittest.TestCase):
    def test_supports_native_binaries(self):
        from shared.definitions.artifacts import ArtifactKind
        from stages.artifact_analysis.providers.zword_dangerous_imports import (
            ZwordDangerousImportsProvider,
        )

        p = ZwordDangerousImportsProvider()
        for kind in (
            ArtifactKind.ELF,
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.MACHO_UNIVERSAL,
        ):
            self.assertTrue(p.supports(kind), kind)

    def test_skips_apk_and_registry_kinds(self):
        """APKs ship JNI .so libraries, but the APK blob itself is not
        what `zword symbols` points at. The JNI .so is a separate ingest."""
        from shared.definitions.artifacts import ArtifactKind
        from stages.artifact_analysis.providers.zword_dangerous_imports import (
            ZwordDangerousImportsProvider,
        )

        p = ZwordDangerousImportsProvider()
        for kind in (
            ArtifactKind.APK,
            ArtifactKind.NPM_PACKAGE,
            ArtifactKind.PYPI_PACKAGE,
            ArtifactKind.DOCKER_IMAGE,
            ArtifactKind.UNKNOWN,
        ):
            self.assertFalse(p.supports(kind), kind)


if __name__ == "__main__":
    unittest.main()
