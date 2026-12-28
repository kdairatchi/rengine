"""Unit tests for the zword strings-hygiene provider.

Tests the pure logic (post-filter regex + finding builder) without
touching the `zword` binary. The subprocess layer is integration-only
and runs in CI where the worker image has zword installed.
"""

from __future__ import annotations

import unittest

from stages.artifact_analysis.providers.zword_strings_hygiene import (
    _QUERIES,
    _StringHit,
    _finding,
)


def _spec(template_id: str) -> dict:
    for s in _QUERIES:
        if s["template_id"] == template_id:
            return s
    raise AssertionError(template_id)


class PostFilterRegex(unittest.TestCase):
    """The post-filter regex is what keeps zword's broad substring query
    honest. Each query's compiled regex must reject predictable false
    positives from zword returning any string containing the query
    substring."""

    def test_url_pattern_accepts_real_urls(self):
        rx = _spec("zword.strings.embedded_url")["post_filter_re"]
        self.assertTrue(rx.search("GET https://api.example.test/v1/"))
        self.assertTrue(rx.search("http://10.0.0.1:8080/health"))

    def test_url_pattern_rejects_mere_word_http(self):
        rx = _spec("zword.strings.embedded_url")["post_filter_re"]
        self.assertFalse(rx.search("httpdocs/manual.html"))
        self.assertFalse(rx.search("set_up_http_client"))

    def test_pem_pattern_accepts_real_pem_headers(self):
        rx = _spec("zword.strings.pem_block_header")["post_filter_re"]
        self.assertTrue(rx.search("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertTrue(rx.search("-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertTrue(rx.search("-----BEGIN CERTIFICATE-----"))

    def test_pem_pattern_rejects_unrelated_begin(self):
        rx = _spec("zword.strings.pem_block_header")["post_filter_re"]
        self.assertFalse(rx.search("BEGIN WORK HERE"))
        self.assertFalse(rx.search("let us BEGIN the process"))

    def test_api_key_pattern_accepts_assignment_shapes(self):
        rx = _spec("zword.strings.api_key_literal")["post_filter_re"]
        self.assertTrue(rx.search('api_key="abc12345defg"'))
        self.assertTrue(rx.search("api_key: supersecret-token-12345"))
        self.assertTrue(rx.search("API-KEY = AKIA1234567890abcdef"))

    def test_api_key_pattern_rejects_bare_word(self):
        rx = _spec("zword.strings.api_key_literal")["post_filter_re"]
        self.assertFalse(rx.search("missing api_key"))
        self.assertFalse(rx.search("api_keyring init()"))


class FindingBuilder(unittest.TestCase):
    def test_matched_at_carries_section_and_address(self):
        spec = _spec("zword.strings.embedded_url")
        hit = _StringHit(
            text="https://evil.example/a",
            section=".rodata",
            address=0x401000,
            file_offset=4096,
            encoding="ascii",
        )
        f = _finding("deadbeef" * 8, hit, spec)
        self.assertEqual(f.template_id, "zword.strings.embedded_url")
        self.assertEqual(f.severity, "INFO")
        self.assertIn(".rodata", f.matched_at)
        self.assertIn("0x401000", f.matched_at)
        self.assertEqual(f.evidence["text"], "https://evil.example/a")
        self.assertEqual(f.evidence["section"], ".rodata")
        self.assertEqual(f.evidence["address"], 0x401000)

    def test_matched_at_tolerates_missing_section_or_address(self):
        spec = _spec("zword.strings.pem_block_header")
        hit = _StringHit(
            text="-----BEGIN RSA PRIVATE KEY-----",
            section=None,
            address=None,
            file_offset=None,
            encoding="ascii",
        )
        f = _finding("x" * 64, hit, spec)
        self.assertIn("@-:-", f.matched_at)
        self.assertEqual(f.severity, "MEDIUM")
        self.assertEqual(f.cwe_ids, ("CWE-321",))

    def test_api_key_finding_carries_cwe_798(self):
        spec = _spec("zword.strings.api_key_literal")
        hit = _StringHit(
            text='api_key="abcdef1234567890"',
            section=".rodata",
            address=0x1000,
            file_offset=0x100,
            encoding="ascii",
        )
        f = _finding("y" * 64, hit, spec)
        self.assertEqual(f.cwe_ids, ("CWE-798",))
        self.assertEqual(f.severity, "LOW")


class SupportsMatrix(unittest.TestCase):
    def test_supports_native_kinds(self):
        from shared.definitions.artifacts import ArtifactKind
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            ZwordStringsHygieneProvider,
        )

        p = ZwordStringsHygieneProvider()
        for kind in (
            ArtifactKind.ELF,
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.MACHO_UNIVERSAL,
            ArtifactKind.APK,
            ArtifactKind.UNKNOWN,
        ):
            self.assertTrue(p.supports(kind), kind)

    def test_rejects_registry_kinds(self):
        """Package registries don't carry a native image to string-scan —
        skip them so we don't waste subprocess budget."""
        from shared.definitions.artifacts import ArtifactKind
        from stages.artifact_analysis.providers.zword_strings_hygiene import (
            ZwordStringsHygieneProvider,
        )

        p = ZwordStringsHygieneProvider()
        for kind in (
            ArtifactKind.NPM_PACKAGE,
            ArtifactKind.PYPI_PACKAGE,
            ArtifactKind.DOCKER_IMAGE,
            ArtifactKind.DYLD_CACHE,
        ):
            self.assertFalse(p.supports(kind), kind)


if __name__ == "__main__":
    unittest.main()
