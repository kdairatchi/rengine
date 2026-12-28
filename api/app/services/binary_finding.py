"""Ticket 35 — BinaryFinding persistence service.

Ingest-time analysis emits ArtifactFindings that have no scan context
(no scan_id, no host, no port). This service persists them to the
artifact-scoped `binary_findings` table using a single Postgres UPSERT
per persist_from_analysis call — one round trip regardless of how many
findings a provider emits.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.vulnerabilities import coerce_severity
from shared.models.binary import Binary, BinaryFinding, BinaryTargetLink
from shared.services.artifact_ingest.base import ArtifactFinding
from shared.utils.datetime import utc_now
from stages.artifact_analysis.stage import AnalysisResult


def finding_fingerprint(
    capability_name: str, template_id: str, matched_at: str
) -> str:
    """Stable 16-hex digest for the (capability, template, matched_at) triple.

    Service-side (not DB-side) so the computation is portable and easy
    to test. See ticket 35 for why the raw `matched_at` string is a bad
    candidate for a composite btree key.
    """
    raw = f"{capability_name}|{template_id}|{matched_at}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class BinaryFindingRead:
    id: uuid.UUID
    binary_id: uuid.UUID
    sha256: str
    capability_name: str
    template_id: str
    severity: str
    matched_at: str
    fingerprint: str
    cwe_ids: list[str]
    cve_ids: list[str]
    description: str | None
    evidence: dict
    first_seen: datetime
    last_seen: datetime
    # Ticket 38 — triage is `None` when the operator hasn't decided yet
    # (effective state = "open"). When present, mirrors
    # BinaryFindingTriageService.TriageRead.
    triage_state: str | None = None
    triage_notes: str | None = None
    triage_updated_at: datetime | None = None


class BinaryFindingService:
    """Persists + queries BinaryFinding rows."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def persist_from_analysis(
        self, binary: Binary, result: AnalysisResult
    ) -> int:
        """Bulk-upsert every finding under one round trip.

        Returns the number of findings that were new (= inserted rows,
        excluding updates). Collision policy: new wins — evidence,
        severity, cwe/cve/description replaced; last_seen refreshed.

        Ticket 36:
        - severity is normalized via coerce_severity (lowercase, fallback
          to "unknown" for anything outside the vocabulary — the raw
          string never lands in the DB).
        - project_id is denormalized from the binary's first link
          (first-project-wins). The denorm feeds the dashboard window
          count without a two-hop join.
        """
        now = utc_now()
        project_id = await self._first_project_for_binary(binary.id)
        rows: list[dict] = []
        for run in result.runs:
            if run.error:
                continue
            for f in run.findings:
                fp = finding_fingerprint(run.capability_name, f.template_id, f.matched_at)
                rows.append(
                    {
                        "id": uuid.uuid4(),
                        "binary_id": binary.id,
                        "project_id": project_id,
                        "capability_name": run.capability_name,
                        "template_id": f.template_id,
                        "severity": coerce_severity(f.severity),
                        "matched_at": f.matched_at,
                        "fingerprint": fp,
                        "cwe_ids": list(f.cwe_ids),
                        "cve_ids": list(f.cve_ids),
                        "description": f.description or None,
                        "evidence": dict(f.evidence),
                        "first_seen": now,
                        "last_seen": now,
                    }
                )
        if not rows:
            return 0

        stmt = pg_insert(BinaryFinding.__table__).values(rows)
        # On collision: keep first_seen AND project_id (first-project
        # wins), replace everything else that might drift between
        # provider versions, refresh last_seen.
        stmt = stmt.on_conflict_do_update(
            constraint="uq_binfind_binary_fp",
            set_={
                "severity": stmt.excluded.severity,
                "cwe_ids": stmt.excluded.cwe_ids,
                "cve_ids": stmt.excluded.cve_ids,
                "description": stmt.excluded.description,
                "evidence": stmt.excluded.evidence,
                "last_seen": stmt.excluded.last_seen,
            },
        )
        await self.session.execute(stmt)
        return len(rows)

    async def _first_project_for_binary(
        self, binary_id: uuid.UUID
    ) -> uuid.UUID | None:
        """First-project-wins — pick the project of the oldest link to
        this binary. A binary added to a second project keeps its
        original project_id (no cascade updates).

        Target is imported lazily so test bootstraps that only stub the
        binary models can still import this service module.
        """
        from shared.models.target import Target

        row = (
            await self.session.execute(
                select(Target.project_id)
                .join(
                    BinaryTargetLink,
                    BinaryTargetLink.target_id == Target.id,
                )
                .where(BinaryTargetLink.binary_id == binary_id)
                .order_by(BinaryTargetLink.linked_at.asc())
                .limit(1)
            )
        ).first()
        return row[0] if row else None

    async def for_binary(self, sha256: str) -> list[BinaryFindingRead]:
        q = (
            select(BinaryFinding, Binary.sha256)
            .join(Binary, Binary.id == BinaryFinding.binary_id)
            .where(Binary.sha256 == sha256)
            .order_by(BinaryFinding.severity, BinaryFinding.last_seen.desc())
        )
        rows = (await self.session.execute(q)).all()
        triage = await self._triage_for_binaries({f.binary_id for (f, _) in rows})
        return [self._read(f, s, triage) for (f, s) in rows]

    async def for_target(self, target_id: uuid.UUID) -> list[BinaryFindingRead]:
        q = (
            select(BinaryFinding, Binary.sha256)
            .join(Binary, Binary.id == BinaryFinding.binary_id)
            .join(
                BinaryTargetLink,
                BinaryTargetLink.binary_id == BinaryFinding.binary_id,
            )
            .where(BinaryTargetLink.target_id == target_id)
            .order_by(BinaryFinding.severity, BinaryFinding.last_seen.desc())
        )
        rows = (await self.session.execute(q)).all()
        triage = await self._triage_for_binaries({f.binary_id for (f, _) in rows})
        return [self._read(f, s, triage) for (f, s) in rows]

    async def metrics(self, project_id: uuid.UUID | None = None) -> dict:
        """Ticket 39 — small metrics panel for operators.

        total rows, by-severity breakdown, by-triage-state breakdown,
        oldest first_seen. No partitioning / reaper decisions until
        operators report a problem — this is the measurement first.
        """
        from shared.models.binary import BinaryFindingTriage

        where = []
        if project_id is not None:
            where.append(BinaryFinding.project_id == project_id)

        total_q = select(func.count()).select_from(BinaryFinding)
        if where:
            total_q = total_q.where(*where)
        total = (await self.session.execute(total_q)).scalar_one()

        sev_q = select(BinaryFinding.severity, func.count()).group_by(
            BinaryFinding.severity
        )
        if where:
            sev_q = sev_q.where(*where)
        # Normalize via coerce_severity so legacy uppercase rows roll up
        # into the same lowercase bucket as new coerced writes.
        by_severity: dict[str, int] = {}
        for s, n in await self.session.execute(sev_q):
            key = coerce_severity(s)
            by_severity[key] = by_severity.get(key, 0) + int(n)

        state_q = (
            select(BinaryFindingTriage.state, func.count())
            .join(
                BinaryFinding,
                (BinaryFinding.binary_id == BinaryFindingTriage.binary_id)
                & (BinaryFinding.fingerprint == BinaryFindingTriage.fingerprint),
            )
            .group_by(BinaryFindingTriage.state)
        )
        if where:
            state_q = state_q.where(*where)
        by_triage_state = {
            s: int(n) for s, n in (await self.session.execute(state_q))
        }

        oldest_q = select(func.min(BinaryFinding.first_seen))
        if where:
            oldest_q = oldest_q.where(*where)
        oldest = (await self.session.execute(oldest_q)).scalar_one_or_none()

        return {
            "total": int(total),
            "by_severity": by_severity,
            "by_triage_state": by_triage_state,
            "untriaged": int(total) - sum(by_triage_state.values()),
            "oldest_first_seen": oldest.isoformat() if oldest else None,
        }

    async def _triage_for_binaries(
        self, binary_ids: set[uuid.UUID]
    ) -> dict[tuple[uuid.UUID, str], tuple[str, str | None, datetime]]:
        """Bulk-load triage for a set of binary ids and return a dict
        keyed on (binary_id, fingerprint)."""
        if not binary_ids:
            return {}
        from shared.models.binary import BinaryFindingTriage

        rows = (
            await self.session.execute(
                select(
                    BinaryFindingTriage.binary_id,
                    BinaryFindingTriage.fingerprint,
                    BinaryFindingTriage.state,
                    BinaryFindingTriage.notes,
                    BinaryFindingTriage.updated_at,
                ).where(BinaryFindingTriage.binary_id.in_(binary_ids))
            )
        ).all()
        return {(bid, fp): (st, nt, ua) for bid, fp, st, nt, ua in rows}

    @staticmethod
    def _read(
        f: BinaryFinding,
        sha256: str,
        triage: dict[tuple[uuid.UUID, str], tuple[str, str | None, datetime]],
    ) -> BinaryFindingRead:
        t = triage.get((f.binary_id, f.fingerprint))
        return BinaryFindingRead(
            id=f.id,
            binary_id=f.binary_id,
            sha256=sha256,
            capability_name=f.capability_name,
            template_id=f.template_id,
            severity=f.severity,
            matched_at=f.matched_at,
            fingerprint=f.fingerprint,
            cwe_ids=list(f.cwe_ids or []),
            cve_ids=list(f.cve_ids or []),
            description=f.description,
            evidence=dict(f.evidence or {}),
            first_seen=f.first_seen,
            last_seen=f.last_seen,
            triage_state=t[0] if t else None,
            triage_notes=t[1] if t else None,
            triage_updated_at=t[2] if t else None,
        )
