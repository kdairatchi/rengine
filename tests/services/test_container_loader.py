"""container_loader: builds providers from DB rows, drops bad ones."""

from __future__ import annotations

import unittest
from unittest import mock

from shared.services.artifact_ingest.container_loader import _build_providers


class _FakeRow:
    def __init__(self, slug, metadata_json):
        self.slug = slug
        self.metadata_json = metadata_json


_MANIFEST = {
    "image": "ghcr.io/x/y:v1",
    "argv_template": ["scan", "{blob_path}"],
    "supports_kinds": ["elf"],
}


class BuildProvidersTests(unittest.TestCase):
    def test_single_good_row_yields_provider(self):
        row = _FakeRow(
            "my.container.scanner",
            {**_MANIFEST, "capability_name": "my.container.scanner"},
        )
        providers = list(_build_providers([row]))
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0].capability_name, "my.container.scanner")

    def test_bad_manifest_is_skipped(self):
        bad_row = _FakeRow("broken.scanner", {"not": "a manifest"})
        good_row = _FakeRow(
            "ok.scanner",
            {**_MANIFEST, "capability_name": "ok.scanner"},
        )
        providers = list(_build_providers([bad_row, good_row]))
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0].capability_name, "ok.scanner")

    def test_slug_capability_mismatch_is_skipped(self):
        mismatched = _FakeRow(
            "slug.A",
            {**_MANIFEST, "capability_name": "slug.B"},
        )
        providers = list(_build_providers([mismatched]))
        self.assertEqual(providers, [])

    def test_empty_metadata_yields_nothing(self):
        row = _FakeRow("some.scanner", None)
        providers = list(_build_providers([row]))
        self.assertEqual(providers, [])

    def test_multiple_rows_build_multiple_providers(self):
        rows = [
            _FakeRow(
                f"scanner.{i}",
                {**_MANIFEST, "capability_name": f"scanner.{i}"},
            )
            for i in range(5)
        ]
        providers = list(_build_providers(rows))
        self.assertEqual(len(providers), 5)
        caps = {p.capability_name for p in providers}
        self.assertEqual(
            caps, {"scanner.0", "scanner.1", "scanner.2", "scanner.3", "scanner.4"}
        )


if __name__ == "__main__":
    unittest.main()
