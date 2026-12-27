"""Persistence + UI-chip composition tests for BinarySource."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import tempfile
import types
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import bootstrap  # noqa: E402
bootstrap()

from tests.services._fixtures import MinimalTarget  # noqa: E402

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


_load("shared.models.binary_source", _HERE / "shared/models/binary_source.py")
svc = _load(
    "app.services.binary_source_service",
    _HERE / "api/app/services/binary_source_service.py",
)

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

from shared.models.binary import Binary  # noqa: E402
from shared.models.binary_source import (  # noqa: E402
    BinarySourceConfidence,
    BinarySourceKind,
    BinarySourceProvider,
)
from shared.definitions.artifacts import ArtifactKind  # noqa: E402


async def _engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    return engine


class AttachAndList(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.engine = self.loop.run_until_complete(_engine())
        self.binary_id = uuid.uuid4()

        async def _seed():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                target = MinimalTarget(id=uuid.uuid4(), name="t1")
                s.add(target)
                s.add(
                    Binary(
                        id=self.binary_id,
                        sha256="a" * 64,
                        kind=ArtifactKind.ELF.value,
                        arch="elf64",
                        filename="app",
                        size_bytes=100,
                    )
                )
                await s.commit()

        self.loop.run_until_complete(_seed())

    def tearDown(self) -> None:
        self.loop.close()

    def test_attach_persists_a_source_row(self) -> None:
        async def _test():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                service = svc.BinarySourceService(s)
                await service.attach(
                    binary_id=self.binary_id,
                    kind=BinarySourceKind.SOURCE_REPO,
                    provider=BinarySourceProvider.GITHUB,
                    url="https://github.com/foo/bar",
                )
                await s.commit()
            async with AsyncSession(self.engine, expire_on_commit=False) as s2:
                service = svc.BinarySourceService(s2)
                rows = await service.list_for_binary(self.binary_id)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0].url, "https://github.com/foo/bar")
                self.assertEqual(
                    rows[0].confidence,
                    BinarySourceConfidence.OPERATOR_VERIFIED.value,
                )

        self.loop.run_until_complete(_test())


class UiChipComposition(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.engine = self.loop.run_until_complete(_engine())
        self.binary_id = uuid.uuid4()

        async def _seed():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                s.add(
                    Binary(
                        id=self.binary_id,
                        sha256="b" * 64,
                        kind=ArtifactKind.APK.value,
                        arch="apk",
                        filename="app.apk",
                        size_bytes=200,
                    )
                )
                await s.commit()

        self.loop.run_until_complete(_seed())

    def tearDown(self) -> None:
        self.loop.close()

    def test_absent_kinds_render_as_greyed_chips(self) -> None:
        async def _test():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                service = svc.BinarySourceService(s)
                chips = await service.ui_chips(self.binary_id)
                # No sources attached — all chips should be present=False
                self.assertTrue(len(chips) > 0)
                self.assertTrue(all(not c.present for c in chips))
                for chip in chips:
                    self.assertIsNone(chip.url)

        self.loop.run_until_complete(_test())

    def test_operator_verified_wins_over_auto_detected(self) -> None:
        async def _test():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                service = svc.BinarySourceService(s)
                # Attach one auto-detected, then one operator-verified of same kind
                await service.attach(
                    binary_id=self.binary_id,
                    kind=BinarySourceKind.SOURCE_REPO,
                    provider=BinarySourceProvider.GITHUB,
                    url="https://github.com/guessed/repo",
                    confidence=BinarySourceConfidence.AUTO_DETECTED,
                )
                await service.attach(
                    binary_id=self.binary_id,
                    kind=BinarySourceKind.SOURCE_REPO,
                    provider=BinarySourceProvider.GITHUB,
                    url="https://github.com/verified/repo",
                    confidence=BinarySourceConfidence.OPERATOR_VERIFIED,
                )
                await s.commit()
                chips = await service.ui_chips(self.binary_id)
                source_repo_chip = next(
                    c for c in chips if c.kind == BinarySourceKind.SOURCE_REPO.value
                )
                self.assertEqual(
                    source_repo_chip.url, "https://github.com/verified/repo"
                )
                self.assertEqual(
                    source_repo_chip.confidence,
                    BinarySourceConfidence.OPERATOR_VERIFIED.value,
                )

        self.loop.run_until_complete(_test())


class AutoDetectAndPersist(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.engine = self.loop.run_until_complete(_engine())
        self.binary_id = uuid.uuid4()
        self.tmp = tempfile.TemporaryDirectory()
        self.blob_path = Path(self.tmp.name) / "blob"

        async def _seed():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                s.add(
                    Binary(
                        id=self.binary_id,
                        sha256="c" * 64,
                        kind=ArtifactKind.ELF.value,
                        arch="elf64",
                        filename="app",
                        size_bytes=50,
                    )
                )
                await s.commit()

        self.loop.run_until_complete(_seed())

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def test_persists_detected_sources_and_dedups(self) -> None:
        self.blob_path.write_bytes(
            b"\x00github.com/anthropics/claude-code\x00more\x00"
        )

        async def _test():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                binary = (
                    await s.execute(
                        __import__(
                            "sqlalchemy", fromlist=["select"]
                        ).select(Binary).where(Binary.id == self.binary_id)
                    )
                ).scalar_one()
                service = svc.BinarySourceService(s)
                first_run = await service.auto_detect_and_persist(
                    binary=binary, blob_path=self.blob_path
                )
                await s.commit()
                self.assertEqual(len(first_run), 1)
                # Second run: nothing new (dedup)
                second_run = await service.auto_detect_and_persist(
                    binary=binary, blob_path=self.blob_path
                )
                await s.commit()
                self.assertEqual(len(second_run), 0)

        self.loop.run_until_complete(_test())


if __name__ == "__main__":
    unittest.main()
