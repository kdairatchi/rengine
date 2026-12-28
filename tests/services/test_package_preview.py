"""Scratch store + preview orchestrator tests.

No network, no FastAPI, no DB. The orchestrator takes a fetcher callable
and a clock — both injected — so TTL, idempotency, and allowlist flow
can be exercised directly.
"""

from __future__ import annotations

import io
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.services.package_registry.preview import (
    AllowlistViolation,
    KindMismatch,
    PreviewService,
    PypiIndexError,
    RegistryPreview,
    SkopeoRequired,
)
from shared.services.package_registry.scratch import ScratchStore, ScratchToken


# ---------------- fixtures ----------------


def _npm_tarball(name: str = "lodash", version: str = "4.17.21") -> bytes:
    import json

    buf = io.BytesIO()
    body = json.dumps({"name": name, "version": version, "license": "MIT"}).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        ti = tarfile.TarInfo(name="package/package.json")
        ti.size = len(body)
        tar.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------- ScratchStore ----------------


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.store = ScratchStore(self.root, ttl_seconds=900, now=self.clock)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_reserve_returns_new_token(self) -> None:
        t = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.assertIsInstance(t, ScratchToken)
        self.assertTrue(t.path.parent.exists())

    def test_reserve_is_idempotent_within_ttl(self) -> None:
        a = self.store.reserve("pkg:npm/lodash@4.17.21")
        b = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.assertEqual(a.token, b.token)
        self.assertEqual(a.path, b.path)

    def test_reserve_distinct_coords_distinct_tokens(self) -> None:
        a = self.store.reserve("pkg:npm/lodash@4.17.21")
        b = self.store.reserve("pkg:npm/underscore@1.13.6")
        self.assertNotEqual(a.token, b.token)

    def test_ttl_expiry_mints_new_token(self) -> None:
        a = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.clock.advance(901)
        b = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.assertNotEqual(a.token, b.token)

    def test_write_and_get(self) -> None:
        t = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.store.write(t, _npm_tarball())
        fetched = self.store.get(t.token)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.token, t.token)
        self.assertTrue(fetched.path.exists())

    def test_get_expired_returns_none(self) -> None:
        t = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.store.write(t, _npm_tarball())
        self.clock.advance(901)
        self.assertIsNone(self.store.get(t.token))

    def test_purge_deletes_expired_paths(self) -> None:
        t = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.store.write(t, _npm_tarball())
        self.assertTrue(t.path.exists())
        self.clock.advance(901)
        self.store.purge_expired()
        self.assertFalse(t.path.exists())

    def test_get_rejects_path_traversal_token(self) -> None:
        self.assertIsNone(self.store.get("../../etc/passwd"))
        self.assertIsNone(self.store.get("foo/bar"))
        self.assertIsNone(self.store.get(""))
        self.assertIsNone(self.store.get("a" * 200))

    def test_discard_removes_token_and_blob(self) -> None:
        t = self.store.reserve("pkg:npm/lodash@4.17.21")
        self.store.write(t, _npm_tarball())
        self.store.discard(t.token)
        self.assertFalse(t.path.exists())
        self.assertIsNone(self.store.get(t.token))

    def test_discard_ignores_malformed_token(self) -> None:
        # Must not raise and must not touch the filesystem.
        self.store.discard("../../etc/passwd")


# ---------------- PreviewService ----------------


class FakeFetcher:
    """Records calls; returns a payload keyed by URL. Callable so it
    matches the `Fetcher` seam (url, max_bytes) -> bytes."""

    def __init__(self, payloads: dict[str, bytes]) -> None:
        self.payloads = payloads
        self.calls: list[str] = []

    def __call__(self, url: str, max_bytes: int) -> bytes:
        self.calls.append(url)
        return self.payloads[url]


class Preview(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.store = ScratchStore(self.root, ttl_seconds=900, now=self.clock)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _service(self, payloads: dict[str, bytes]) -> PreviewService:
        return PreviewService(
            store=self.store,
            fetcher=FakeFetcher(payloads),
            allowlist=("registry.npmjs.org",),
        )

    def test_npm_preview_happy_path(self) -> None:
        tgz = _npm_tarball()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        svc = self._service({url: tgz})
        preview = svc.preview("pkg:npm/lodash@4.17.21")
        self.assertIsInstance(preview, RegistryPreview)
        self.assertEqual(preview.kind, ArtifactKind.NPM_PACKAGE)
        self.assertEqual(preview.declared_version, "4.17.21")
        self.assertEqual(preview.license, "MIT")
        self.assertEqual(preview.size_bytes, len(tgz))
        self.assertTrue(preview.sha256)
        self.assertTrue(preview.scratch_token)

    def test_allowlist_violation_blocks_fetch(self) -> None:
        svc = PreviewService(
            store=self.store,
            fetcher=FakeFetcher({}),
            allowlist=("allowed.example.com",),
        )
        with self.assertRaises(AllowlistViolation):
            svc.preview("pkg:npm/lodash@4.17.21")
        self.assertEqual(svc._fetcher.calls, [], "no HTTP attempted")

    def test_second_preview_same_coord_idempotent(self) -> None:
        tgz = _npm_tarball()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        svc = self._service({url: tgz})
        a = svc.preview("pkg:npm/lodash@4.17.21")
        b = svc.preview("pkg:npm/lodash@4.17.21")
        self.assertEqual(a.scratch_token, b.scratch_token)
        self.assertEqual(
            len(svc._fetcher.calls), 1, "second preview must reuse cache"
        )

    def test_mismatched_kind_raises(self) -> None:
        """PURL says npm but the payload isn't an npm tarball."""
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        svc = self._service({url: b"not-a-tarball"})
        with self.assertRaises(KindMismatch):
            svc.preview("pkg:npm/lodash@4.17.21")

    def test_pypi_two_hop(self) -> None:
        import json as _json
        import tarfile

        # sdist bytes
        sdist_buf = io.BytesIO()
        body = b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache-2.0\n"
        with tarfile.open(fileobj=sdist_buf, mode="w:gz") as tar:
            ti = tarfile.TarInfo(name="requests-2.31.0/PKG-INFO")
            ti.size = len(body)
            tar.addfile(ti, io.BytesIO(body))
        sdist_bytes = sdist_buf.getvalue()

        asset_url = "https://files.pythonhosted.org/packages/xx/requests-2.31.0.tar.gz"
        index_url = "https://pypi.org/pypi/requests/2.31.0/json"
        index_payload = _json.dumps({
            "urls": [{"packagetype": "sdist", "url": asset_url}]
        }).encode()

        svc = PreviewService(
            store=self.store,
            fetcher=FakeFetcher({
                index_url: index_payload,
                asset_url: sdist_bytes,
            }),
            allowlist=("pypi.org", "files.pythonhosted.org"),
        )
        preview = svc.preview("pkg:pypi/requests@2.31.0")
        self.assertEqual(preview.kind, ArtifactKind.PYPI_PACKAGE)
        self.assertEqual(preview.declared_version, "2.31.0")
        self.assertEqual(preview.license, "Apache-2.0")

    def test_pypi_asset_host_outside_allowlist_blocks_second_hop(self) -> None:
        import json as _json

        index_url = "https://pypi.org/pypi/requests/2.31.0/json"
        index_payload = _json.dumps({
            "urls": [
                {"packagetype": "sdist", "url": "https://evil.example.com/x.tgz"}
            ]
        }).encode()
        svc = PreviewService(
            store=self.store,
            fetcher=FakeFetcher({index_url: index_payload}),
            allowlist=("pypi.org",),  # files.pythonhosted.org absent
        )
        with self.assertRaises(AllowlistViolation):
            svc.preview("pkg:pypi/requests@2.31.0")

    def test_pypi_index_without_urls_raises(self) -> None:
        import json as _json

        index_url = "https://pypi.org/pypi/requests/2.31.0/json"
        svc = PreviewService(
            store=self.store,
            fetcher=FakeFetcher({index_url: _json.dumps({"urls": []}).encode()}),
            allowlist=("pypi.org", "files.pythonhosted.org"),
        )
        with self.assertRaises(PypiIndexError):
            svc.preview("pkg:pypi/requests@2.31.0")

    def test_docker_preview_rejected_until_skopeo_wired(self) -> None:
        svc = PreviewService(
            store=self.store,
            fetcher=FakeFetcher({}),
            allowlist=("registry-1.docker.io",),
        )
        with self.assertRaises(SkopeoRequired):
            svc.preview("pkg:docker/library/nginx@sha256:abc")

    def test_kind_mismatch_discards_cached_blob(self) -> None:
        """A retry of the same coord after a mismatch must re-fetch, not
        resurrect the mismatched cache."""
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        svc = self._service({url: b"not-a-tarball"})
        with self.assertRaises(KindMismatch):
            svc.preview("pkg:npm/lodash@4.17.21")
        # Second call should mint a NEW scratch token; cache was cleared.
        svc._fetcher.payloads[url] = _npm_tarball()
        preview = svc.preview("pkg:npm/lodash@4.17.21")
        self.assertEqual(preview.kind, ArtifactKind.NPM_PACKAGE)
        self.assertEqual(len(svc._fetcher.calls), 2, "retry must re-fetch")

    def test_claim_scratch_round_trips(self) -> None:
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        svc = self._service({url: _npm_tarball()})
        preview = svc.preview("pkg:npm/lodash@4.17.21")
        token = svc.claim_scratch(preview.scratch_token)
        self.assertIsNotNone(token)
        self.assertEqual(token.token, preview.scratch_token)
        self.assertTrue(token.path.exists())

    def test_claim_scratch_rejects_bad_token(self) -> None:
        svc = self._service({})
        self.assertIsNone(svc.claim_scratch("../../etc/passwd"))


if __name__ == "__main__":
    unittest.main()
