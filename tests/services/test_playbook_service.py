"""Ticket 45a — PlaybookService CRUD + queue_run tests."""

from __future__ import annotations

import asyncio
import unittest
import uuid

from tests.services._fixtures import _HERE, _load

_load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
_load("shared.models.fields", _HERE / "shared/models/fields.py")
_load("shared.models.playbook", _HERE / "shared/models/playbook.py")
_load("shared.services.playbook.steps", _HERE / "shared/services/playbook/steps.py")
_load("shared.services.playbook", _HERE / "shared/services/playbook/__init__.py")
_load("app.services.playbook", _HERE / "api/app/services/playbook.py")

import sys  # noqa: E402

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

pb_mod = sys.modules["shared.models.playbook"]
Playbook = pb_mod.Playbook
PlaybookRun = pb_mod.PlaybookRun

svc_mod = sys.modules["app.services.playbook"]
PlaybookService = svc_mod.PlaybookService
PlaybookValidationError = svc_mod.PlaybookValidationError
PlaybookNotFound = svc_mod.PlaybookNotFound
slugify = svc_mod.slugify


class Slugify(unittest.TestCase):
    def test_lowercase_dasherized(self):
        self.assertEqual(slugify("My First Playbook"), "my-first-playbook")

    def test_multiple_specials_collapse(self):
        self.assertEqual(slugify("APK -- recon!!"), "apk-recon")

    def test_empty_fallback(self):
        self.assertEqual(slugify("!!!"), "playbook")

    def test_truncation_at_80(self):
        self.assertEqual(len(slugify("x" * 200)), 80)


class ServiceCRUD(unittest.TestCase):
    def setUp(self) -> None:
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()

    async def _engine(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(SQLModel.metadata.create_all)
        return engine

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    def test_create_and_list(self):
        project_id = uuid.uuid4()

        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                self.assertEqual(await svc.list_for_project(project_id), [])

                book = await svc.create(
                    project_id=project_id,
                    name="Install Strix then audit",
                    steps=[
                        {
                            "kind": "marketplace_install",
                            "config": {"slug": "strix"},
                        },
                        {
                            "kind": "strix_source",
                            "config": {
                                "source_repo_url": "https://github.com/x/y"
                            },
                        },
                    ],
                )
                self.assertEqual(book.slug, "install-strix-then-audit")
                self.assertEqual(len(book.steps), 2)

                listed = await svc.list_for_project(project_id)
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0].slug, book.slug)

        self._run(t())

    def test_create_rejects_invalid_steps(self):
        project_id = uuid.uuid4()

        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                with self.assertRaises(PlaybookValidationError):
                    await svc.create(
                        project_id=project_id,
                        name="broken",
                        steps=[{"kind": "mystery"}],
                    )

        self._run(t())

    def test_update_steps(self):
        project_id = uuid.uuid4()

        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                book = await svc.create(
                    project_id=project_id,
                    name="start",
                    steps=[{"kind": "doctor", "config": {}}],
                )

                updated = await svc.update_steps(
                    project_id=project_id,
                    slug=book.slug,
                    steps=[
                        {"kind": "doctor", "config": {}},
                        {
                            "kind": "marketplace_install",
                            "config": {"slug": "redroid"},
                        },
                    ],
                    description="updated",
                )
                self.assertEqual(len(updated.steps), 2)
                self.assertEqual(updated.description, "updated")

        self._run(t())

    def test_delete(self):
        project_id = uuid.uuid4()

        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                book = await svc.create(
                    project_id=project_id,
                    name="go",
                    steps=[{"kind": "doctor", "config": {}}],
                )
                self.assertTrue(await svc.delete(project_id, book.slug))
                self.assertFalse(await svc.delete(project_id, book.slug))

        self._run(t())

    def test_queue_run_seeds_step_results(self):
        project_id = uuid.uuid4()
        target_id = uuid.uuid4()

        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                book = await svc.create(
                    project_id=project_id,
                    name="three step",
                    steps=[
                        {"kind": "doctor", "config": {}},
                        {
                            "kind": "marketplace_install",
                            "config": {"slug": "strix"},
                        },
                        {
                            "kind": "strix_source",
                            "config": {
                                "source_repo_url": "https://example.com/r"
                            },
                        },
                    ],
                )
                run = await svc.queue_run(
                    project_id=project_id,
                    slug=book.slug,
                    target_id=target_id,
                )
                self.assertEqual(run.state, "queued")
                self.assertEqual(run.target_id, target_id)
                self.assertEqual(len(run.step_results_json), 3)
                self.assertEqual(run.step_results_json[0]["kind"], "doctor")
                self.assertEqual(
                    run.step_results_json[0]["state"], "queued"
                )
                self.assertEqual(run.step_results_json[2]["idx"], 2)

                fetched = await svc.get_run(run.id)
                self.assertIsNotNone(fetched)
                self.assertEqual(fetched.id, run.id)

        self._run(t())

    def test_queue_run_unknown_slug(self):
        async def t():
            engine = await self._engine()
            async with AsyncSession(engine, expire_on_commit=False) as s:
                svc = PlaybookService(s)
                with self.assertRaises(PlaybookNotFound):
                    await svc.queue_run(
                        project_id=uuid.uuid4(),
                        slug="does-not-exist",
                    )

        self._run(t())


if __name__ == "__main__":
    unittest.main()
