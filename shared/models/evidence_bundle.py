"""EvidenceBundle — researcher-supplied browser capture artifacts.

[sidecar-ok: new SQLModel in the models package for a new domain object
(evidence bundles uploaded by an external browser tool like Interceptor).
The stock pattern in shared/models/ is one SQLModel table-file per
domain object — see binary.py, android_run.py, target.py — and this
extends that pattern, not a parallel registry.]

One row per researcher upload: a HAR plus 0..N screenshots plus a short
metadata envelope (account_label, run_id, note). The researcher's label
and the HAR contents are UNVERIFIED context; the server records them,
hashes them, and never trusts them to describe the account they claim.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Index
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.definitions.evidence_bundle import (
    MAX_HAR_BYTES,
    MAX_LABEL_LEN,
    MAX_META_BYTES,
    MAX_NOTE_LEN,
    MAX_SCREENSHOT_BYTES,
    MAX_SCREENSHOTS,
)
from shared.models.fields import text_column
from shared.utils.datetime import utc_now


__all__ = [
    "EvidenceBundle",
    "MAX_HAR_BYTES",
    "MAX_LABEL_LEN",
    "MAX_META_BYTES",
    "MAX_NOTE_LEN",
    "MAX_SCREENSHOT_BYTES",
    "MAX_SCREENSHOTS",
]


class EvidenceBundle(SQLModel, table=True):
    __tablename__ = "evidence_bundles"
    __table_args__ = (
        Index("ix_evidence_bundles_target", "target_id"),
        Index("ix_evidence_bundles_uploader", "uploader_id"),
        Index("ix_evidence_bundles_har_sha256", "har_sha256"),
        Index("ix_evidence_bundles_vulnerability_id", "vulnerability_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    target_id: uuid.UUID = SQLField(
        foreign_key="targets.id", index=True, ondelete="CASCADE"
    )
    uploader_id: uuid.UUID | None = SQLField(
        default=None, foreign_key="users.id", ondelete="SET NULL"
    )
    # T-106 — optional per-finding attachment. A bundle keeps living on
    # target + run even if the vuln it was attached to is deleted
    # (SET NULL), because researcher-uploaded evidence is tied to the
    # test session, not to any single vuln the scanner emitted.
    vulnerability_id: uuid.UUID | None = SQLField(
        default=None,
        foreign_key="vulnerabilities.id",
        ondelete="SET NULL",
    )
    # Researcher-supplied: an opaque label like "accountA" / "staff-user".
    # We DO NOT verify this matches the HAR cookies or any real principal.
    # It is advisory metadata, not a security claim.
    account_label: str = SQLField(default="", max_length=MAX_LABEL_LEN)
    # Opaque to the server; the researcher can carry a client-side
    # correlation id (e.g. Interceptor's workflow run id).
    run_id: str | None = SQLField(default=None, max_length=100, index=True)
    note: str | None = text_column()

    # Content hashes for de-dup and integrity.
    har_sha256: str = SQLField(max_length=64, index=True)
    har_bytes: int = SQLField(default=0)
    screenshot_count: int = SQLField(default=0)
    screenshot_total_bytes: int = SQLField(default=0)

    # Server-owned storage path, RELATIVE to MEDIA_ROOT.  Server generates
    # it; the researcher's filename never appears here.
    storage_dir: str = SQLField(max_length=200)

    created_at: datetime = SQLField(default_factory=utc_now, index=True)
