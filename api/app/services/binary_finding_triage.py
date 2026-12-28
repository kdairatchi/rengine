"""Ticket 38 — BinaryFindingTriage service.

set_triage / get_for_binary / get_for_binary_fingerprints — operators
decide a finding is open/confirmed/false_positive/accepted; the row is
keyed on (binary_id, fingerprint) so the decision follows the blob,
not any particular target link.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Sequence

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.definitions.vulnerabilities import SUPPRESSED_STATES, VULN_STATES
from shared.models.binary import BinaryFindingTriage
from shared.utils.datetime import utc_now


class InvalidTriageState(ValueError):
    pass


@dataclass(slots=True)
class TriageRead:
    state: str
    notes: str | None
    decided_by: uuid.UUID | None
    decided_at: datetime
    updated_at: datetime


class BinaryFindingTriageService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def set_triage(
        self,
        *,
        binary_id: uuid.UUID,
        fingerprint: str,
        state: str,
        notes: str | None,
        decided_by: uuid.UUID | None,
    ) -> TriageRead:
        if state not in VULN_STATES:
            raise InvalidTriageState(
                f"state must be one of {VULN_STATES!r}; got {state!r}"
            )
        now = utc_now()
        stmt = (
            pg_insert(BinaryFindingTriage.__table__)
            .values(
                id=uuid.uuid4(),
                binary_id=binary_id,
                fingerprint=fingerprint,
                state=state,
                notes=notes,
                decided_by=decided_by,
                decided_at=now,
                updated_at=now,
            )
            .on_conflict_do_update(
                constraint="uq_binfind_triage_binary_fp",
                set_={
                    "state": state,
                    "notes": notes,
                    "decided_by": decided_by,
                    "decided_at": now,
                    "updated_at": now,
                },
            )
        )
        await self.session.execute(stmt)
        await self.session.commit()
        return TriageRead(
            state=state,
            notes=notes,
            decided_by=decided_by,
            decided_at=now,
            updated_at=now,
        )

    async def get_for_binary(
        self, binary_id: uuid.UUID
    ) -> dict[str, TriageRead]:
        """fingerprint → TriageRead for every finding on this binary."""
        rows = (
            await self.session.execute(
                select(BinaryFindingTriage).where(
                    BinaryFindingTriage.binary_id == binary_id
                )
            )
        ).scalars().all()
        return {
            r.fingerprint: TriageRead(
                state=r.state,
                notes=r.notes,
                decided_by=r.decided_by,
                decided_at=r.decided_at,
                updated_at=r.updated_at,
            )
            for r in rows
        }

    async def suppressed_fingerprints_for_binaries(
        self, binary_ids: Sequence[uuid.UUID]
    ) -> set[tuple[uuid.UUID, str]]:
        """(binary_id, fingerprint) pairs whose triage state is
        suppressed (false_positive | accepted). Used by the dashboard
        count to exclude resolved findings."""
        if not binary_ids:
            return set()
        rows = (
            await self.session.execute(
                select(
                    BinaryFindingTriage.binary_id,
                    BinaryFindingTriage.fingerprint,
                ).where(
                    BinaryFindingTriage.binary_id.in_(binary_ids),
                    BinaryFindingTriage.state.in_(SUPPRESSED_STATES),
                )
            )
        ).all()
        return {(bid, fp) for bid, fp in rows}
