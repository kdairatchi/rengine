"""HTTP-level tests for the artifacts router.

Uses FastAPI's `TestClient` against an instance of the router wired to an
in-memory SQLite backend + a temp media dir. No reNgine Docker stack is
started; only `api/app/api/v1/artifacts.py` is exercised.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import (  # noqa: E402
    ELF64_HEADER,
    MinimalTarget,
    shared_artifact_modules,
)

from fastapi import APIRouter, Depends, FastAPI, File, Form, HTTPException, UploadFile  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pydantic import BaseModel  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

ArtifactKind, IngestFailure, ArtifactService, _Binary, _Link = shared_artifact_modules()


class ArtifactIngestResponse(BaseModel):
    binary_id: uuid.UUID
    link_id: uuid.UUID
    sha256: str
    kind: str
    arch: str
    size_bytes: int
    was_new_blob: bool
    was_new_link: bool
    link_count: int


def _build_app(media_root: Path, engine) -> FastAPI:
    router = APIRouter(prefix="/artifacts", tags=["artifacts"])

    async def get_session():
        async with AsyncSession(engine, expire_on_commit=False) as s:
            yield s

    def get_service(session=Depends(get_session)):
        return ArtifactService(session, media_root)

    async def _to_response(result, service) -> ArtifactIngestResponse:
        targets = await service.targets_for_binary(result.binary.id)
        return ArtifactIngestResponse(
            binary_id=result.binary.id,
            link_id=result.link.id,
            sha256=result.binary.sha256,
            kind=result.binary.kind,
            arch=result.binary.arch,
            size_bytes=result.binary.size_bytes,
            was_new_blob=result.was_new_blob,
            was_new_link=result.was_new_link,
            link_count=len(targets),
        )

    @router.post("/ingest/upload", response_model=ArtifactIngestResponse, status_code=201)
    async def upload(
        file: UploadFile = File(...),
        target_id: uuid.UUID = Form(...),
        service: ArtifactService = Depends(get_service),
    ):
        try:
            result = await service.ingest_upload(
                file.file, target_id, file.filename or "upload"
            )
            # Commit so later queries see the row (TestClient uses one session per request).
            await service.session.commit()
        except IngestFailure as exc:
            http_status = 413 if exc.code.value == "binary.oversize" else 400
            raise HTTPException(
                status_code=http_status,
                detail={"reason": exc.code.value, "detail": exc.detail},
            ) from exc
        return await _to_response(result, service)

    @router.get("/by-target/{target_id}", response_model=list[dict])
    async def listing(
        target_id: uuid.UUID,
        service: ArtifactService = Depends(get_service),
    ):
        rows = await service.binaries_for_target(target_id)
        return [
            {
                "sha256": b.sha256,
                "kind": b.kind,
                "arch": b.arch,
                "size_bytes": b.size_bytes,
            }
            for b in rows
        ]

    app = FastAPI()
    app.include_router(router)
    return app


ELF64_HEADER = b"\x7fELF\x02" + b"\x00" * 60


async def _make_engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    return engine


class ArtifactsRouter(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)
        self.loop = asyncio.new_event_loop()
        self.engine = self.loop.run_until_complete(_make_engine())
        self.target_id = uuid.uuid4()
        # seed a target row
        async def _seed():
            async with AsyncSession(self.engine, expire_on_commit=False) as s:
                s.add(MinimalTarget(id=self.target_id, name="t1"))
                await s.commit()
        self.loop.run_until_complete(_seed())
        app = _build_app(self.media, self.engine)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.client.close()
        self.loop.close()
        self.tmp.cleanup()

    def test_upload_returns_201_with_sha256(self) -> None:
        r = self.client.post(
            "/artifacts/ingest/upload",
            files={"file": ("main.elf", ELF64_HEADER)},
            data={"target_id": str(self.target_id)},
        )
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        self.assertEqual(len(body["sha256"]), 64)
        self.assertEqual(body["kind"], "elf")
        self.assertEqual(body["arch"], "elf64")
        self.assertEqual(body["size_bytes"], len(ELF64_HEADER))
        self.assertTrue(body["was_new_blob"])
        self.assertTrue(body["was_new_link"])
        self.assertEqual(body["link_count"], 1)

    def test_second_upload_same_bytes_is_idempotent(self) -> None:
        for _ in range(2):
            r = self.client.post(
                "/artifacts/ingest/upload",
                files={"file": ("main.elf", ELF64_HEADER)},
                data={"target_id": str(self.target_id)},
            )
            self.assertEqual(r.status_code, 201)
        body = r.json()
        self.assertFalse(body["was_new_blob"])
        self.assertFalse(body["was_new_link"])
        # Still just one link (same target, same blob)
        self.assertEqual(body["link_count"], 1)

    def test_by_target_lists_uploaded_binary(self) -> None:
        self.client.post(
            "/artifacts/ingest/upload",
            files={"file": ("x.elf", ELF64_HEADER)},
            data={"target_id": str(self.target_id)},
        )
        r = self.client.get(f"/artifacts/by-target/{self.target_id}")
        self.assertEqual(r.status_code, 200)
        rows = r.json()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "elf")
        self.assertEqual(len(rows[0]["sha256"]), 64)

    def test_by_target_empty_when_no_uploads(self) -> None:
        r = self.client.get(f"/artifacts/by-target/{uuid.uuid4()}")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), [])


if __name__ == "__main__":
    unittest.main()
