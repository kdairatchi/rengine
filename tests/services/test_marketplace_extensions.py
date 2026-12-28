"""Tests for the DockerHub + template-source + metrics extensions."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class DockerHubTests(unittest.IsolatedAsyncioTestCase):
    """Pure-client search + manifest skeleton generation."""

    async def test_empty_query_returns_empty(self):
        from shared.services.marketplace.dockerhub import search

        self.assertEqual(await search(""), [])
        self.assertEqual(await search("   "), [])

    async def test_search_parses_dockerhub_payload(self):
        from shared.services.marketplace.dockerhub import search

        payload = {
            "results": [
                {
                    "repo_name": "projectdiscovery/nuclei",
                    "short_description": "fast vuln scanner",
                    "star_count": 123,
                    "pull_count": 456,
                    "is_official": False,
                    "last_updated": "2026-12-28T00:00:00Z",
                },
                {
                    "repo_name": "library/alpine",
                    "short_description": "base image",
                    "star_count": 9999,
                    "pull_count": 10**9,
                    "is_official": True,
                    "last_updated": "2026-12-01T00:00:00Z",
                },
            ]
        }

        class _FakeResp:
            def raise_for_status(self):
                return None

            def json(self):
                return payload

        class _FakeClient:
            def __init__(self, *_a, **_k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return None

            async def get(self, *_a, **_k):
                return _FakeResp()

        with mock.patch(
            "shared.services.marketplace.dockerhub.httpx.AsyncClient",
            _FakeClient,
        ):
            results = await search("nuclei")
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].image, "projectdiscovery/nuclei")
        self.assertTrue(results[1].is_official)
        # Each result carries a manifest hint
        hint = results[0].suggested_manifest
        self.assertEqual(hint["image"], "projectdiscovery/nuclei:latest")
        self.assertEqual(hint["network"], "none")  # safe default
        self.assertEqual(hint["run_as_user"], "65534:65534")

    async def test_http_failure_returns_empty(self):
        import httpx

        from shared.services.marketplace.dockerhub import search

        class _BoomClient:
            def __init__(self, *_a, **_k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return None

            async def get(self, *_a, **_k):
                raise httpx.HTTPError("rate limited")

        with mock.patch(
            "shared.services.marketplace.dockerhub.httpx.AsyncClient",
            _BoomClient,
        ):
            self.assertEqual(await search("nuclei"), [])


class TemplateSourceParseTests(unittest.TestCase):
    def test_discover_manifests_finds_files(self):
        from shared.services.marketplace.template_source import _discover_manifests

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.manifest.json").write_text("{}")
            (root / "sub").mkdir()
            (root / "sub" / "b.manifest.json").write_text("{}")
            (root / "README.md").write_text("ignored")
            found = _discover_manifests(root)
        self.assertEqual(len(found), 2)
        self.assertTrue(all(p.name.endswith(".manifest.json") for p in found))

    def test_parse_rejects_bad_manifest(self):
        from shared.services.marketplace.template_source import (
            _parse_manifest_file,
        )

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.manifest.json"
            path.write_text("{}")  # empty, fails ContainerManifest.parse
            manifest, err = _parse_manifest_file(path)
        self.assertIsNone(manifest)
        self.assertTrue(err)

    def test_parse_accepts_valid_manifest(self):
        from shared.services.marketplace.template_source import (
            _parse_manifest_file,
        )

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "good.manifest.json"
            path.write_text(
                json.dumps(
                    {
                        "capability_name": "foo.bar",
                        "image": "ghcr.io/x/y:v1",
                        "argv_template": ["scan", "{blob_path}"],
                        "supports_kinds": ["elf"],
                    }
                )
            )
            manifest, err = _parse_manifest_file(path)
        self.assertIsNotNone(manifest)
        self.assertEqual(err, "")
        self.assertEqual(manifest.capability_name, "foo.bar")


class ContainerMetricsParseTests(unittest.TestCase):
    def test_parse_mem_usage_units(self):
        from shared.services.marketplace.container_metrics import (
            _parse_mem_usage,
        )

        self.assertEqual(_parse_mem_usage("100MiB / 512MiB"), 100 * 1024**2)
        self.assertEqual(_parse_mem_usage("2GiB / 4GiB"), 2 * 1024**3)
        self.assertEqual(_parse_mem_usage("500KiB"), 500 * 1024)
        self.assertEqual(_parse_mem_usage(""), 0)
        self.assertEqual(_parse_mem_usage("garbage / 4GiB"), 0)

    def test_parse_cpu_pct(self):
        from shared.services.marketplace.container_metrics import _parse_cpu

        self.assertEqual(_parse_cpu("12.5%"), 12.5)
        self.assertEqual(_parse_cpu("0%"), 0.0)
        self.assertEqual(_parse_cpu(""), 0.0)
        self.assertEqual(_parse_cpu("junk"), 0.0)


class StopGuardTests(unittest.IsolatedAsyncioTestCase):
    async def test_stop_refuses_without_docker_binary(self):
        from shared.services.marketplace.container_metrics import stop

        with mock.patch(
            "shared.services.marketplace.container_metrics.shutil.which",
            return_value=None,
        ):
            self.assertFalse(await stop("rengine-scan--foo--abc"))

    async def test_stop_refuses_empty_name(self):
        from shared.services.marketplace.container_metrics import stop

        self.assertFalse(await stop(""))


if __name__ == "__main__":
    unittest.main()
