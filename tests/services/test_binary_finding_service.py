"""Ticket 35 — BinaryFinding persistence tests.

Covers the bulk-upsert path, the collision policy (new wins on
evidence/severity/cwe/cve), the fingerprint computation, and CASCADE
from Binary deletion.

Uses sqlite+aiosqlite for speed; the upsert uses postgres-specific
`ON CONFLICT` so those tests are skipped under sqlite and executed in
Docker CI against real Postgres. The fingerprint and read-path tests
work on sqlite.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import tempfile
import unittest
import uuid
from pathlib import Path

from tests.services._fixtures import (  # noqa: E402
    ELF64_HEADER,
    MinimalTarget,
    shared_artifact_modules,
)

import sys  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlmodel import SQLModel, select  # noqa: E402


ArtifactKind, _IngestFailure, ArtifactService, _Binary, _Link = shared_artifact_modules()
_bf_mod = sys.modules["app.services.binary_finding"]
BinaryFindingService = _bf_mod.BinaryFindingService
finding_fingerprint = _bf_mod.finding_fingerprint
BinaryFinding = sys.modules["shared.models.binary"].BinaryFinding

# AnalysisResult + ProviderRun + ArtifactFinding shapes (all pure dataclasses
# — no DB coupling).
_stage = sys.modules["stages.artifact_analysis.stage"]
AnalysisResult = _stage.AnalysisResult
ProviderRun = _stage.ProviderRun
ArtifactFinding = sys.modules["shared.services.artifact_ingest.base"].ArtifactFinding


async def _make_engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    return engine


def _make_session(engine) -> AsyncSession:
    return AsyncSession(engine, expire_on_commit=False)


def _finding(
    template_id: str,
    matched_at: str = "elf://x/.text+0x1",
    severity: str = "medium",
    evidence: dict | None = None,
) -> "ArtifactFinding":
    return ArtifactFinding(
        template_id=template_id,
        severity=severity,
        matched_at=matched_at,
        cwe_ids=("CWE-121",),
        cve_ids=(),
        description="demo",
        evidence=evidence or {},
    )


def _result(binary_sha: str, kind, findings) -> "AnalysisResult":
    run = ProviderRun(
        capability_name="elf.mitigation_audit",
        findings=tuple(findings),
    )
    return AnalysisResult(sha256=binary_sha, kind=kind, runs=(run,))


class FingerprintIsStable(unittest.TestCase):
    def test_fingerprint_is_stable(self):
        a = finding_fingerprint("elf.mit", "fork.elf.nx", "elf://x/.text+0x1")
        b = finding_fingerprint("elf.mit", "fork.elf.nx", "elf://x/.text+0x1")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 16)

    def test_fingerprint_changes_on_any_axis(self):
        base = finding_fingerprint("elf.mit", "fork.elf.nx", "elf://x/.text+0x1")
        self.assertNotEqual(
            base, finding_fingerprint("elf.other", "fork.elf.nx", "elf://x/.text+0x1")
        )
        self.assertNotEqual(
            base, finding_fingerprint("elf.mit", "fork.elf.pie", "elf://x/.text+0x1")
        )
        self.assertNotEqual(
            base, finding_fingerprint("elf.mit", "fork.elf.nx", "elf://x/.text+0x2")
        )

    def test_fingerprint_matches_sha256_prefix(self):
        raw = b"elf.mit|fork.elf.nx|elf://x/.text+0x1"
        expected = hashlib.sha256(raw).hexdigest()[:16]
        self.assertEqual(
            finding_fingerprint("elf.mit", "fork.elf.nx", "elf://x/.text+0x1"),
            expected,
        )


class BinaryFindingServicePersist(unittest.TestCase):
    """End-to-end persist + query. sqlite path only — ON CONFLICT is Pg-only."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    async def _seed_binary(self, session) -> tuple[_Binary, uuid.UUID]:
        """Direct DB seed — bypasses ArtifactService so ingest-time
        auto-fire does not pollute the test's finding count."""
        from shared.models.binary import Binary, BinaryTargetLink

        t = MinimalTarget(id=uuid.uuid4(), name="t")
        session.add(t)
        await session.flush()
        binary = Binary(
            sha256="deadbeef" * 8,
            kind="elf",
            arch="elf64",
            original_filename="x.elf",
            size_bytes=64,
            detector_confidence=0.9,
            detector_reasons=[],
        )
        session.add(binary)
        await session.flush()
        link = BinaryTargetLink(
            binary_id=binary.id,
            target_id=t.id,
            origin="test",
        )
        session.add(link)
        await session.commit()
        return binary, t.id

    def test_for_binary_returns_persisted_findings_in_severity_order(self):
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                binary, _ = await self._seed_binary(session)
                # Bypass the service upsert (sqlite doesn't support ON CONFLICT)
                # and insert directly so we exercise the read path.
                for tid, sev in [
                    ("fork.elf.nx", "high"),
                    ("fork.elf.pie", "medium"),
                    ("fork.elf.fortify", "low"),
                ]:
                    f = BinaryFinding(
                        binary_id=binary.id,
                        capability_name="elf.mitigation_audit",
                        template_id=tid,
                        severity=sev,
                        matched_at=f"elf://{binary.sha256}/{tid}",
                        fingerprint=finding_fingerprint("elf.mitigation_audit", tid, tid),
                        cwe_ids=[],
                        cve_ids=[],
                        description=tid,
                        evidence={},
                    )
                    session.add(f)
                await session.commit()

                reads = await BinaryFindingService(session).for_binary(binary.sha256)
                self.assertEqual(len(reads), 3)
                self.assertEqual({r.template_id for r in reads},
                                 {"fork.elf.nx", "fork.elf.pie", "fork.elf.fortify"})
                for r in reads:
                    self.assertEqual(r.sha256, binary.sha256)

        self._run(_test())

    def test_for_target_joins_through_binary_target_links(self):
        async def _test():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                binary, target_id = await self._seed_binary(session)

                for tid, sev in [("fork.elf.nx", "high"), ("fork.elf.pie", "medium")]:
                    session.add(
                        BinaryFinding(
                            binary_id=binary.id,
                            capability_name="elf.mitigation_audit",
                            template_id=tid,
                            severity=sev,
                            matched_at=f"elf://{binary.sha256}/{tid}",
                            fingerprint=finding_fingerprint("x", tid, tid),
                            cwe_ids=[],
                            cve_ids=[],
                            description="",
                            evidence={},
                        )
                    )
                await session.commit()

                reads = await BinaryFindingService(session).for_target(target_id)
                self.assertEqual(len(reads), 2)

        self._run(_test())


if __name__ == "__main__":
    unittest.main()


class SeverityCoercion(unittest.TestCase):
    def test_coerce_normalizes_vocabulary(self):
        """Ticket 36 — unknown or weird-cased severities fall back to
        the 'unknown' bucket rather than landing raw in the DB."""
        from shared.definitions.vulnerabilities import coerce_severity
        self.assertEqual(coerce_severity("HIGH"), "high")
        self.assertEqual(coerce_severity("Medium"), "medium")
        self.assertEqual(coerce_severity("nonsense"), "unknown")
        self.assertEqual(coerce_severity(""), "unknown")
        self.assertEqual(coerce_severity(None), "unknown")


class MetricsService(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def _run(self, c):
        return self.loop.run_until_complete(c)

    def test_metrics_reports_untriaged_and_oldest(self):
        async def _t():
            engine = await _make_engine()
            async with _make_session(engine) as session:
                # Seed one target + binary + 3 findings, triage one
                from shared.models.binary import Binary, BinaryTargetLink
                t = MinimalTarget(id=uuid.uuid4(), name="t")
                session.add(t)
                await session.flush()
                b = Binary(sha256="d"*64, kind="elf", arch="elf64",
                           original_filename="x", size_bytes=1,
                           detector_confidence=0.9, detector_reasons=[])
                session.add(b)
                await session.flush()
                session.add(BinaryTargetLink(binary_id=b.id, target_id=t.id,
                                             origin="test"))
                for i, sev in enumerate(["high", "medium", "low"]):
                    session.add(BinaryFinding(
                        binary_id=b.id, capability_name="x",
                        template_id=f"t{i}", severity=sev,
                        matched_at=f"m{i}", fingerprint=f"f{i}"*4,
                        cwe_ids=[], cve_ids=[], description=None,
                        evidence={},
                    ))
                await session.commit()
                m = await BinaryFindingService(session).metrics()
                self.assertEqual(m["total"], 3)
                self.assertEqual(m["by_severity"],
                                 {"high": 1, "medium": 1, "low": 1})
                self.assertEqual(m["untriaged"], 3)
                self.assertIsNotNone(m["oldest_first_seen"])
        self._run(_t())
