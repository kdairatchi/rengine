"""Service + persistence tests for `ArtifactService`.

Uses an in-memory SQLite database so these run without the full reNgine
Docker stack. The service uses async SQLAlchemy as the real reNgine runtime
does, so persistence semantics (dedup via sha256, BinaryTargetLink many-to-many)
are exercised end-to-end.
"""

from __future__ import annotations

import asyncio
import io
import tempfile
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import (  # noqa: E402
    ELF64_HEADER,
    PE_HEADER,
    MinimalTarget,
    shared_artifact_modules,
)

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

ArtifactKind, _IngestFailure, ArtifactService, _Binary, _Link = shared_artifact_modules()


async def _make_engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    return engine


def _make_session(engine) -> AsyncSession:
    # expire_on_commit=False keeps already-loaded instances usable after commit,
    # matching reNgine's own session factory convention.
    return AsyncSession(engine, expire_on_commit=False)


class ArtifactServiceIngest(unittest.TestCase):
    """End-to-end: ingest → DB row → dedup."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    def _target(self) -> uuid.UUID:
        return uuid.uuid4()

    def test_upload_persists_binary_and_link(self) -> None:
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                t = MinimalTarget(id=uuid.uuid4(), name="t1")
                session.add(t)
                await session.commit()

                service = ArtifactService(session, self.media)
                result = await service.ingest_upload(
                    io.BytesIO(ELF64_HEADER), t.id, "main.elf"
                )
                await session.commit()

                self.assertTrue(result.was_new_blob)
                self.assertTrue(result.was_new_link)
                self.assertEqual(result.binary.kind, ArtifactKind.ELF.value)
                self.assertEqual(result.binary.arch, "elf64")
                self.assertEqual(result.binary.size_bytes, len(ELF64_HEADER))
                self.assertEqual(result.link.target_id, t.id)

        self._run(_test())

    def test_same_bytes_dedup_to_one_binary(self) -> None:
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                t = MinimalTarget(id=uuid.uuid4(), name="t1")
                session.add(t)
                await session.commit()

                service = ArtifactService(session, self.media)
                r1 = await service.ingest_upload(io.BytesIO(ELF64_HEADER), t.id, "a")
                r2 = await service.ingest_upload(io.BytesIO(ELF64_HEADER), t.id, "b")
                await session.commit()

                self.assertEqual(r1.binary.id, r2.binary.id)
                self.assertFalse(r2.was_new_blob)
                self.assertFalse(r2.was_new_link)

                binaries = await service.binaries_for_target(t.id)
                self.assertEqual(len(binaries), 1)

        self._run(_test())

    def test_same_bytes_under_two_targets_two_links_one_blob(self) -> None:
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                t_a = MinimalTarget(id=uuid.uuid4(), name="target-a")
                t_b = MinimalTarget(id=uuid.uuid4(), name="target-b")
                session.add_all([t_a, t_b])
                await session.commit()

                service = ArtifactService(session, self.media)
                r_a = await service.ingest_upload(io.BytesIO(ELF64_HEADER), t_a.id, "a")
                r_b = await service.ingest_upload(io.BytesIO(ELF64_HEADER), t_b.id, "b")
                await session.commit()

                self.assertEqual(r_a.binary.id, r_b.binary.id)
                self.assertTrue(r_a.was_new_blob)
                self.assertFalse(r_b.was_new_blob)
                self.assertTrue(r_a.was_new_link)
                self.assertTrue(r_b.was_new_link)
                self.assertNotEqual(r_a.link.id, r_b.link.id)

                targets = await service.targets_for_binary(r_a.binary.id)
                self.assertEqual(set(targets), {t_a.id, t_b.id})

        self._run(_test())

    def test_different_bytes_distinct_binaries(self) -> None:
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                t = MinimalTarget(id=uuid.uuid4(), name="t1")
                session.add(t)
                await session.commit()

                service = ArtifactService(session, self.media)
                r_elf = await service.ingest_upload(io.BytesIO(ELF64_HEADER), t.id, "e")
                r_pe = await service.ingest_upload(io.BytesIO(PE_HEADER), t.id, "p")
                await session.commit()

                self.assertNotEqual(r_elf.binary.id, r_pe.binary.id)
                self.assertEqual(r_elf.binary.kind, ArtifactKind.ELF.value)
                self.assertEqual(r_pe.binary.kind, ArtifactKind.PE.value)

                binaries = await service.binaries_for_target(t.id)
                self.assertEqual(len(binaries), 2)

        self._run(_test())


if __name__ == "__main__":
    unittest.main()
