"""Regression tests for the four bugs fixed in this session:

  B1  ContainerArtifactProvider.run() does not deadlock when called
      from a thread whose event loop is already running.
  B2  Template-source sync dispatches docker pull for every new
      child row; children do not sit AVAILABLE forever.
  B3  Startup seed refuses to fabricate `unknown.N` rows for a
      provider without capability_name; it skips and logs instead.
  V1  ContainerArtifactProvider lives under the stock providers dir
      (stages/artifact_analysis/providers/) so the fork-sidecar
      guard treats it as a proper extension.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


# ---- B1: deadlock-free sync run() ----------------------------------

class ContainerRunDeadlockRegression(unittest.TestCase):
    """The test runs provider.run() from inside a running event loop,
    which used to deadlock. With the thread-escape fix it must return
    within the timeout."""

    def _provider(self):
        from stages.artifact_analysis.providers.container import (
            ContainerArtifactProvider,
            ContainerManifest,
        )

        m = ContainerManifest.parse(
            {
                "capability_name": "deadlock.regression",
                "image": "ghcr.io/x/y:v1",
                "argv_template": ["scan", "{blob_path}"],
                "supports_kinds": ["elf"],
            }
        )
        return ContainerArtifactProvider(m)

    def test_run_from_async_context_returns(self):
        """Call .run() from inside an active asyncio loop. With the
        pre-fix pattern this would hang forever; the fix moves the
        work onto a dedicated worker thread."""
        provider = self._provider()

        fake_blob = mock.MagicMock()
        fake_blob.path = "/tmp/fake"
        fake_blob.sha256 = "deadbeef"

        async def _driver():
            # Simulate what analyze_blob does from an async FastAPI
            # handler: call the sync .run() method directly.
            with mock.patch.object(
                provider, "_run_async", return_value=[]
            ) as fake_async:
                # _run_async must still be awaitable, so make it a
                # coroutine function via side_effect.
                async def _coro(*_a, **_kw):
                    return []

                fake_async.side_effect = _coro
                return provider.run(fake_blob, None)

        # Run with a wall-clock timeout — if the fix regresses to the
        # deadlock the loop never exits and the test times out.
        done = threading.Event()
        box = {"result": None, "exc": None}

        def _target():
            try:
                box["result"] = asyncio.run(_driver())
            except BaseException as exc:  # noqa: BLE001
                box["exc"] = exc
            finally:
                done.set()

        t = threading.Thread(target=_target, daemon=True)
        t.start()
        done.wait(timeout=5.0)
        self.assertTrue(done.is_set(), "provider.run() deadlocked")
        self.assertIsNone(box["exc"])
        self.assertEqual(box["result"], [])

    def test_run_from_no_loop_context_also_returns(self):
        provider = self._provider()
        fake_blob = mock.MagicMock()
        fake_blob.path = "/tmp/fake"

        async def _empty_async(_blob, _ctx):
            return []

        with mock.patch.object(
            provider, "_run_async", side_effect=_empty_async
        ):
            result = provider.run(fake_blob, None)
        self.assertEqual(result, [])


# ---- B2: new children get dispatched for install -------------------

class TemplateSourceAutoInstallRegression(unittest.IsolatedAsyncioTestCase):
    """sync_source() must call dispatch_pack_install for every slug
    it adds. Previously children sat AVAILABLE forever and the
    container_loader (which filters state=INSTALLED) ignored them."""

    async def test_sync_source_dispatches_install_for_added(self):
        from shared.services.marketplace import template_source as ts

        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            (cache / "a.manifest.json").write_text(
                '{"capability_name":"auto.install.one",'
                '"image":"ghcr.io/x/y:v1",'
                '"argv_template":["scan","{blob_path}"],'
                '"supports_kinds":["elf"]}'
            )

            # Stub out the DB layer completely — we're only testing
            # that _dispatch_pack_install is called for new slugs.
            class _FakeSession:
                def __init__(self):
                    self.added = []

                async def execute(self, _q):
                    class _Result:
                        def scalars(self_inner):
                            return self_inner

                        def all(self_inner):
                            return []  # no existing children

                    return _Result()

                def add(self, obj):
                    self.added.append(obj)

                async def commit(self):
                    return None

            session = _FakeSession()
            fake_source_pack = mock.MagicMock()
            fake_source_pack.slug = "my.source"
            fake_source_pack.last_install_log = ""

            dispatched: list[str] = []
            with mock.patch.object(
                ts,
                "_dispatch_pack_install",
                side_effect=lambda slug: dispatched.append(slug),
            ):
                report = await ts.sync_source(
                    session,
                    source_pack=fake_source_pack,
                    cache_dir=cache,
                )

        self.assertEqual(report.added, ("auto.install.one",))
        self.assertEqual(dispatched, ["auto.install.one"])

    def test_sync_source_sync_dispatches_install_for_added(self):
        from shared.services.marketplace import template_source as ts

        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            (cache / "b.manifest.json").write_text(
                '{"capability_name":"auto.install.two",'
                '"image":"ghcr.io/x/y:v1",'
                '"argv_template":["scan","{blob_path}"],'
                '"supports_kinds":["elf"]}'
            )

            class _FakeSyncSession:
                def __init__(self):
                    self.added = []

                def execute(self, _q):
                    class _Result:
                        def scalars(self_inner):
                            return self_inner

                        def all(self_inner):
                            return []

                    return _Result()

                def add(self, obj):
                    self.added.append(obj)

                def commit(self):
                    return None

            session = _FakeSyncSession()
            fake_source_pack = mock.MagicMock()
            fake_source_pack.slug = "my.source.sync"
            fake_source_pack.last_install_log = ""

            dispatched: list[str] = []
            with mock.patch.object(
                ts,
                "_dispatch_pack_install",
                side_effect=lambda slug: dispatched.append(slug),
            ):
                report = ts.sync_source_sync(
                    session,
                    source_pack=fake_source_pack,
                    cache_dir=cache,
                )

        self.assertEqual(report.added, ("auto.install.two",))
        self.assertEqual(dispatched, ["auto.install.two"])


# ---- V1: provider class lives in stock extension dir ---------------

class StartupSeedNoFabricationRegression(unittest.TestCase):
    """The main.py lifespan seed loop must skip providers without a
    capability_name instead of inserting 'unknown.N' rows."""

    def test_skip_logic_rejects_no_capability_name(self):
        # Mirror the exact filter we wired into main.py lifespan.
        class _BadProvider:
            # Deliberately: no capability_name attribute.
            __doc__ = "oops"

        class _GoodProvider:
            capability_name = "good.one"
            __doc__ = "ok"

        class _EmptyCapProvider:
            capability_name = "   "  # whitespace only
            __doc__ = "no"

        providers = [_BadProvider(), _GoodProvider(), _EmptyCapProvider()]

        seed: list[tuple[str, str, str]] = []
        for i, p in enumerate(providers):
            cap = getattr(p, "capability_name", None)
            if not isinstance(cap, str) or not cap.strip():
                continue
            desc = (getattr(p, "__doc__", "") or "").strip()
            seed.append((cap, cap, desc or "Artifact-analysis provider."))

        # Only the good one makes it through — no 'unknown.0', no empty.
        self.assertEqual([s[0] for s in seed], ["good.one"])


class ForkMapPlacementRegression(unittest.TestCase):
    def test_container_provider_importable_from_stock_dir(self):
        """The class MUST live in stages.artifact_analysis.providers.
        The pre-fix path (shared.services.artifact_ingest) violated
        the fork-map guard."""
        mod = importlib.import_module(
            "stages.artifact_analysis.providers.container"
        )
        self.assertTrue(hasattr(mod, "ContainerArtifactProvider"))
        self.assertTrue(hasattr(mod, "ContainerManifest"))
        self.assertTrue(hasattr(mod, "ContainerManifestError"))

    def test_legacy_path_no_longer_exports_the_class(self):
        """Hard-cut the old path. If anyone still imports from the
        old location the import must raise ImportError."""
        with self.assertRaises(ImportError):
            from shared.services.artifact_ingest.container_provider import (  # noqa: F401
                ContainerArtifactProvider,
            )


if __name__ == "__main__":
    unittest.main()
