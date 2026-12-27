"""Tests for ticket 33's binary source auto-detector."""

from __future__ import annotations

import importlib.util
import sys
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


src = _load(
    "shared.services.binary_sources",
    _HERE / "shared/services/binary_sources/__init__.py",
)
ArtifactKind = sys.modules["shared.definitions.artifacts"].ArtifactKind


class ElfSourceDetection(unittest.TestCase):
    def test_github_repo_from_strings(self) -> None:
        data = b"...some binary data\x00github.com/anthropics/claude-code\x00more..."
        sources = src.detect_elf_sources(data)
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0].kind, src.BinarySourceKind.SOURCE_REPO)
        self.assertEqual(sources[0].provider, src.BinarySourceProvider.GITHUB)
        self.assertEqual(
            sources[0].url, "https://github.com/anthropics/claude-code"
        )
        self.assertEqual(
            sources[0].confidence, src.BinarySourceConfidence.AUTO_DETECTED
        )

    def test_gitlab_repo_from_strings(self) -> None:
        data = b"\x00gitlab.com/some-org/some-project/raw/master..."
        sources = src.detect_elf_sources(data)
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0].provider, src.BinarySourceProvider.GITLAB)
        self.assertIn("gitlab.com/some-org/some-project", sources[0].url)

    def test_no_source_markers_returns_empty(self) -> None:
        self.assertEqual(src.detect_elf_sources(b"no markers here"), [])

    def test_trims_git_suffix_from_repo_name(self) -> None:
        data = b"\x00github.com/foo/bar.git\x00"
        sources = src.detect_elf_sources(data)
        self.assertEqual(sources[0].url, "https://github.com/foo/bar")


class ApkSourceDetection(unittest.TestCase):
    def test_package_name_yields_store_urls(self) -> None:
        sources = src.detect_apk_sources(
            b"opaque", package_name="com.example.app"
        )
        urls = {s.url for s in sources}
        self.assertIn(
            "https://play.google.com/store/apps/details?id=com.example.app", urls
        )
        self.assertIn(
            "https://www.apkmirror.com/apk/com.example.app/", urls
        )

    def test_invalid_package_name_is_ignored(self) -> None:
        sources = src.detect_apk_sources(b"opaque", package_name="Not A Valid Name")
        # No store URLs should be emitted — only possible strings hits
        urls = [s.url for s in sources]
        self.assertFalse(any("play.google.com" in u for u in urls))

    def test_apk_with_github_link_in_dex_still_detects(self) -> None:
        data = b"..github.com/android-team/example-app.."
        sources = src.detect_apk_sources(data, package_name="")
        urls = [s.url for s in sources]
        self.assertTrue(any("github.com/android-team/example-app" in u for u in urls))


class TopLevelDispatch(unittest.TestCase):
    def test_elf_kind_routes_to_elf_detector(self) -> None:
        sources = src.detect_sources(
            ArtifactKind.ELF, b"\x00github.com/foo/bar\x00"
        )
        self.assertEqual(len(sources), 1)

    def test_pe_kind_also_scans_for_github(self) -> None:
        sources = src.detect_sources(
            ArtifactKind.PE, b"\x00github.com/pe-vendor/app\x00"
        )
        self.assertEqual(len(sources), 1)

    def test_macho_kind_also_scans_for_github(self) -> None:
        sources = src.detect_sources(
            ArtifactKind.MACHO, b"\x00github.com/macho-vendor/tool\x00"
        )
        self.assertEqual(len(sources), 1)

    def test_apk_kind_routes_with_extras(self) -> None:
        sources = src.detect_sources(
            ArtifactKind.APK,
            b"\x00github.com/android/os\x00",
            extras={"package_name": "com.android.chrome"},
        )
        urls = {s.url for s in sources}
        self.assertTrue(any("play.google.com" in u for u in urls))
        self.assertTrue(any("github.com/android/os" in u for u in urls))

    def test_unknown_kind_returns_empty(self) -> None:
        sources = src.detect_sources(ArtifactKind.UNKNOWN, b"anything")
        self.assertEqual(sources, [])


class UiChipKindsContract(unittest.TestCase):
    def test_all_chip_kinds_are_valid_kinds(self) -> None:
        from shared.models.binary_source import UI_CHIP_KINDS, BinarySourceKind

        for k in UI_CHIP_KINDS:
            self.assertIsInstance(k, BinarySourceKind)

    def test_chip_kind_order_is_deterministic(self) -> None:
        # Order matters for UI consistency — first chip should be
        # SOURCE_REPO (most important for the operator).
        from shared.models.binary_source import UI_CHIP_KINDS, BinarySourceKind

        self.assertEqual(UI_CHIP_KINDS[0], BinarySourceKind.SOURCE_REPO)


if __name__ == "__main__":
    unittest.main()
