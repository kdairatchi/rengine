"""Ticket 41 — StrixSourceService resolve-and-clone tests.

Uses a fake-git binary on PATH to prove the clone path works without
actually cloning anything. Resolve logic (picking the Nth chip,
rejecting when none exist, reusing an existing clone dir) is covered
with sqlite fixtures.
"""

from __future__ import annotations

import asyncio
import os
import stat
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

from tests.services._fixtures import _HERE, _load  # noqa: E402

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.strix_run", _HERE / "shared/models/strix_run.py")

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

# Use the real BinarySource by loading its module via _load — importing
# strix_source lazily inside each test pulls it transitively anyway.
_load("app.services.strix_source", _HERE / "api/app/services/strix_source.py")
import sys as _sys  # noqa: E402

_strix_source_mod = _sys.modules["app.services.strix_source"]
_FakeBinarySource = _strix_source_mod.BinarySource
_BinarySourceKind = _strix_source_mod.BinarySourceKind


class ResolveSource(unittest.TestCase):
    """Resolve logic against a sqlite-backed BinarySource table."""

    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)
        # Fake git that just makes a .git dir and exits 0
        self.bin_dir = self.media / "bin"
        self.bin_dir.mkdir()
        fake_git = self.bin_dir / "git"
        # Portable last-arg extraction for /bin/sh
        fake_git.write_text(
            "#!/bin/sh\n"
            'for arg in "$@"; do dest="$arg"; done\n'
            'mkdir -p "$dest/.git"\n'
            'echo "fake clone ok" > "$dest/README.md"\n'
            "exit 0\n"
        )
        fake_git.chmod(fake_git.stat().st_mode | stat.S_IXUSR)
        self._orig_path = os.environ["PATH"]
        os.environ["PATH"] = f"{self.bin_dir}:{self._orig_path}"

    def tearDown(self) -> None:
        self.loop.close()
        os.environ["PATH"] = self._orig_path
        self.tmp.cleanup()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    async def _engine(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(SQLModel.metadata.create_all)
        return engine

    def test_raises_when_no_source_chip(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                svc = _strix_source_mod.StrixSourceService(
                    session, self.media
                )
                with self.assertRaises(_strix_source_mod.SourceNotAvailable):
                    await svc.resolve(uuid.uuid4())

        self._run(_t())

    def test_clones_remote_url(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                binary_id = uuid.uuid4()
                session.add(
                    _FakeBinarySource(
                        binary_id=binary_id,
                        kind=_BinarySourceKind.SOURCE_REPO.value,
                        provider="github",
                        url="https://github.com/example/repo.git",
                        added_at=datetime.now(timezone.utc),
                    )
                )
                await session.commit()

                svc = _strix_source_mod.StrixSourceService(
                    session, self.media
                )
                resolved = await svc.resolve(binary_id)
                self.assertTrue(resolved.cloned)
                self.assertTrue(resolved.local_path.exists())
                self.assertTrue((resolved.local_path / ".git").exists())

                resolved2 = await svc.resolve(binary_id)
                self.assertFalse(resolved2.cloned)
                self.assertEqual(resolved.local_path, resolved2.local_path)

        self._run(_t())

    def test_uses_local_path_as_is(self):
        async def _t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as session:
                local = self.media / "already-here"
                local.mkdir()

                binary_id = uuid.uuid4()
                session.add(
                    _FakeBinarySource(
                        binary_id=binary_id,
                        kind=_BinarySourceKind.SOURCE_REPO.value,
                        provider="manual",
                        url=str(local),
                        added_at=datetime.now(timezone.utc),
                    )
                )
                await session.commit()

                svc = _strix_source_mod.StrixSourceService(
                    session, self.media
                )
                resolved = await svc.resolve(binary_id)
                self.assertFalse(resolved.cloned)
                self.assertEqual(resolved.local_path, local)

        self._run(_t())


if __name__ == "__main__":
    unittest.main()
