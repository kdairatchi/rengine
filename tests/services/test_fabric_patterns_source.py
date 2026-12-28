"""Ticket 50-06 — fabric-patterns TEMPLATE_SOURCE sync.

Dir-walking + metadata-shape tests that don't need a live DB.
The DB-backed upsert path is identical in shape to template_source,
so we trust the shared lifecycle semantics and verify only what's
unique here: pattern directory discovery, name validation,
description extraction, metadata shape, and dispatch routing.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "api"), str(ROOT / "worker")]


class PatternDirectoryDiscovery(unittest.TestCase):
    """_discover_patterns walks `<cache>/<subdir>/*/system.md`."""

    def test_finds_three_patterns(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _discover_patterns,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            patterns = root / "patterns"
            for name in ("summarize", "extract_insights", "analyze_logs"):
                d = patterns / name
                d.mkdir(parents=True)
                (d / "system.md").write_text(f"# {name}\n\nDoes {name}.\n")

            found = _discover_patterns(root, "patterns")
        names = [p.name for p in found]
        self.assertEqual(sorted(names), sorted([
            "analyze_logs", "extract_insights", "summarize",
        ]))

    def test_skips_dirs_without_system_md(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _discover_patterns,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "patterns"
            (p / "has_system").mkdir(parents=True)
            (p / "has_system" / "system.md").write_text("ok")
            (p / "no_system").mkdir()
            (p / "no_system" / "README.md").write_text("not a pattern")

            found = _discover_patterns(root, "patterns")
        self.assertEqual([p.name for p in found], ["has_system"])

    def test_missing_subdir_returns_empty(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _discover_patterns,
        )

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(_discover_patterns(Path(td), "patterns"), [])

    def test_respects_pattern_cap(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _MAX_PATTERNS_PER_SOURCE,
            _discover_patterns,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "patterns"
            # Make the cap +50 so we can assert the stop.
            for i in range(_MAX_PATTERNS_PER_SOURCE + 50):
                d = root / f"p{i:05d}"
                d.mkdir(parents=True)
                (d / "system.md").write_text("x")
            found = _discover_patterns(Path(td), "patterns")
        self.assertEqual(len(found), _MAX_PATTERNS_PER_SOURCE)


class PatternDescriptionExtraction(unittest.TestCase):
    """_read_pattern_description pulls the first paragraph of
    system.md, skipping headings and front-matter."""

    def _write(self, text: str) -> Path:
        td = tempfile.mkdtemp()
        d = Path(td) / "mypat"
        d.mkdir()
        (d / "system.md").write_text(text)
        return d

    def test_first_paragraph_after_heading(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _read_pattern_description,
        )

        d = self._write(
            "# IDENTITY\n\nYou are a security analyst.\n\n# STEPS\n..."
        )
        self.assertEqual(
            _read_pattern_description(d), "You are a security analyst."
        )

    def test_truncates_at_400(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _read_pattern_description,
        )

        body = "A " * 400  # 800 chars
        d = self._write(f"# H\n\n{body}")
        got = _read_pattern_description(d)
        self.assertLessEqual(len(got), 400)

    def test_empty_file_fallbacks(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _read_pattern_description,
        )

        d = self._write("")
        self.assertEqual(_read_pattern_description(d), "Fabric pattern: mypat")

    def test_only_headings_fallbacks(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _read_pattern_description,
        )

        d = self._write("# H1\n## H2\n### H3\n")
        self.assertEqual(_read_pattern_description(d), "Fabric pattern: mypat")


class ChildMetadataShape(unittest.TestCase):
    """_metadata_blob_for_pattern produces the exact shape the
    runner expects to read back on scan — runner_type + pattern +
    image + timeout + source_slug."""

    def test_shape(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _metadata_blob_for_pattern,
        )

        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            pat = cache / "patterns" / "summarize"
            pat.mkdir(parents=True)

            blob = _metadata_blob_for_pattern(
                source_slug="ai.fabric.patterns",
                pattern_name="summarize",
                pattern_dir=pat,
                cache_dir=cache,
                image="kayvan/fabric:latest",
                timeout_s=180,
            )

        self.assertEqual(blob["runner_type"], "fabric")
        self.assertEqual(blob["fabric_pattern"], "summarize")
        self.assertEqual(blob["fabric_image"], "kayvan/fabric:latest")
        self.assertEqual(blob["fabric_timeout_s"], 180)
        self.assertEqual(blob["source_slug"], "ai.fabric.patterns")
        self.assertEqual(blob["source_path"], "patterns/summarize")


class PatternNameValidation(unittest.TestCase):
    """_PATTERN_NAME_RE rejects attacker-planted odd names so they
    can't poison the marketplace with a strange slug."""

    def test_accepts_snake_case(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _PATTERN_NAME_RE,
        )

        for ok in (
            "summarize",
            "analyze_logs",
            "find_hidden_message",
            "create-security-report",
            "pattern123",
            "a",
        ):
            self.assertTrue(_PATTERN_NAME_RE.match(ok), ok)

    def test_rejects_hostile(self):
        from shared.services.marketplace.fabric_patterns_source import (
            _PATTERN_NAME_RE,
        )

        for bad in (
            "../escape",
            ".dotfile",
            "has space",
            "has/slash",
            "UPPER_CASE",
            "name;rm -rf",
            "",
            "x" * 65,
        ):
            self.assertIsNone(_PATTERN_NAME_RE.match(bad), bad)


class FormatDispatcher(unittest.TestCase):
    """source_sync dispatches by metadata.source_format with a
    safe default of 'container-manifests'."""

    def test_default_is_container_manifests(self):
        try:
            from shared.services.marketplace.source_sync import _resolve_format
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="s", name="s", kind="template_source",
            description="", metadata_json={},
        )
        self.assertEqual(_resolve_format(row), "container-manifests")

    def test_recognizes_fabric_patterns(self):
        try:
            from shared.services.marketplace.source_sync import _resolve_format
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="s", name="s", kind="template_source",
            description="",
            metadata_json={"source_format": "fabric-patterns"},
        )
        self.assertEqual(_resolve_format(row), "fabric-patterns")

    def test_unknown_format_raises_in_dispatcher(self):
        import asyncio

        try:
            from shared.services.marketplace.source_sync import sync_source
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="s", name="s", kind="template_source",
            description="",
            metadata_json={"source_format": "not-a-format"},
        )
        with self.assertRaises(ValueError) as cm:
            asyncio.get_event_loop().run_until_complete(
                sync_source(session=None, source_pack=row, cache_dir=Path("/tmp"))
            )
        self.assertIn("unknown source_format", str(cm.exception))
        self.assertIn("container-manifests", str(cm.exception))
        self.assertIn("fabric-patterns", str(cm.exception))


class SourceParamsResolution(unittest.TestCase):
    """_resolve_source_params reads tunables out of source_pack
    metadata with safe defaults when any is missing or malformed."""

    def test_defaults(self):
        try:
            from shared.services.marketplace.fabric_patterns_source import (
                _resolve_source_params,
            )
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="s", name="s", kind="template_source",
            description="", metadata_json=None,
        )
        subdir, image, timeout = _resolve_source_params(row)
        self.assertEqual(subdir, "patterns")
        self.assertEqual(image, "kayvan/fabric:latest")
        self.assertEqual(timeout, 180)

    def test_overrides(self):
        try:
            from shared.services.marketplace.fabric_patterns_source import (
                _resolve_source_params,
            )
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        row = MarketplacePack(
            slug="s", name="s", kind="template_source",
            description="",
            metadata_json={
                "patterns_subdir": "mypatterns",
                "fabric_image": "ghcr.io/ksylvan/fabric:v1",
                "fabric_timeout_s": 60,
            },
        )
        subdir, image, timeout = _resolve_source_params(row)
        self.assertEqual(subdir, "mypatterns")
        self.assertEqual(image, "ghcr.io/ksylvan/fabric:v1")
        self.assertEqual(timeout, 60)

    def test_timeout_clamps(self):
        try:
            from shared.services.marketplace.fabric_patterns_source import (
                _resolve_source_params,
            )
            from shared.models.marketplace import MarketplacePack
        except ModuleNotFoundError as exc:
            self.skipTest(f"dev dep missing: {exc}")

        for raw, want in ((5, 10), (99999, 1800), ("bad", 180), (None, 180)):
            row = MarketplacePack(
                slug="s", name="s", kind="template_source",
                description="",
                metadata_json={"fabric_timeout_s": raw},
            )
            _, _, t = _resolve_source_params(row)
            self.assertEqual(t, want, f"{raw!r} -> {t} (want {want})")


if __name__ == "__main__":
    unittest.main()
