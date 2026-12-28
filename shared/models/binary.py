"""`Binary` + `BinaryTargetLink` SQLModel rows.

Per ADR-0003 the blob itself is content-addressed; the `Binary` row holds
metadata; `BinaryTargetLink` is the many-to-many edge to `Target`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Column, Index, UniqueConstraint
from sqlalchemy.types import JSON
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.definitions.artifacts import ArtifactKind
from shared.models.fields import json_dict, json_list, text_column
from shared.utils.datetime import utc_now

if TYPE_CHECKING:
    pass


MAX_FILENAME_LENGTH = 512
MAX_ARCH_LENGTH = 32
MAX_ORIGIN_LENGTH = 1024


class Binary(SQLModel, table=True):
    """One row per unique content-addressed blob.

    Keyed by sha256 (unique); the on-disk file lives at
    `scan_media/binaries/<sha256[:2]>/<sha256>/blob` (see ADR-0003).
    """

    __tablename__ = "binaries"
    __table_args__ = (
        UniqueConstraint("sha256", name="uq_binaries_sha256"),
        Index("ix_binaries_kind", "kind"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    sha256: str = SQLField(max_length=64, index=True)
    kind: str = SQLField(
        default=ArtifactKind.UNKNOWN.value,
        max_length=32,
    )
    arch: str = SQLField(default="", max_length=MAX_ARCH_LENGTH)
    original_filename: str = SQLField(default="", max_length=MAX_FILENAME_LENGTH)
    size_bytes: int = SQLField(default=0)
    has_debug_info: bool = SQLField(default=False)
    is_stripped: bool = SQLField(default=False)
    detector_confidence: float = SQLField(default=0.0)
    detector_reasons: list = SQLField(
        default_factory=list, sa_column=Column(JSON, nullable=False)
    )
    slices: list = SQLField(
        default_factory=list,
        sa_column=Column(JSON, nullable=False),
    )
    first_seen: datetime = SQLField(default_factory=utc_now)
    last_seen: datetime = SQLField(default_factory=utc_now)


class BinaryTargetLink(SQLModel, table=True):
    """Many-to-many edge between Binary and Target."""

    __tablename__ = "binary_target_links"
    __table_args__ = (
        UniqueConstraint(
            "binary_id", "target_id", name="uq_binary_target_link_identity"
        ),
        Index("ix_binary_target_links_target", "target_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    binary_id: uuid.UUID = SQLField(
        foreign_key="binaries.id", ondelete="CASCADE", index=True
    )
    target_id: uuid.UUID = SQLField(
        foreign_key="targets.id", ondelete="CASCADE", index=True
    )
    origin: str = SQLField(default="", max_length=MAX_ORIGIN_LENGTH)
    linked_at: datetime = SQLField(default_factory=utc_now)


class BinaryFinding(SQLModel, table=True):
    """Ticket 35 — artifact-scoped finding (no scan_id).

    Fingerprint = sha256(capability_name|template_id|matched_at)[:16];
    the unique on (binary_id, fingerprint) carries the operator rule
    "one finding per (binary_sha256, capability, template, matched_at)"
    across re-ingests of the same blob.

    Collision semantics (service layer): replace evidence / severity /
    cwe_ids / cve_ids / description, bump last_seen. New wins over old
    because operators care about the current state, not the drift.
    """

    __tablename__ = "binary_findings"
    __table_args__ = (
        UniqueConstraint(
            "binary_id", "fingerprint", name="uq_binfind_binary_fp"
        ),
        Index("ix_binary_findings_template", "template_id"),
        Index("ix_binary_findings_severity", "severity"),
        Index("ix_binary_findings_project", "project_id"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    binary_id: uuid.UUID = SQLField(
        foreign_key="binaries.id", ondelete="CASCADE", index=True
    )
    # Ticket 36 — first-project-wins denorm. Lets the dashboard window
    # count prune by project without joining through
    # binary_target_links. Nullable: findings persisted BEFORE the
    # column existed have no project; the LEFT JOIN path still works.
    # Set at persist time from the binary's first BinaryTargetLink.
    project_id: uuid.UUID | None = SQLField(default=None)
    capability_name: str = SQLField(max_length=120)
    template_id: str = SQLField(max_length=200)
    severity: str = SQLField(max_length=16)
    matched_at: str = SQLField(max_length=2000)
    fingerprint: str = SQLField(max_length=16)
    cwe_ids: list = json_list()
    cve_ids: list = json_list()
    description: str | None = text_column()
    evidence: dict = json_dict()
    first_seen: datetime = SQLField(default_factory=utc_now)
    last_seen: datetime = SQLField(default_factory=utc_now)


class BinaryFindingTriage(SQLModel, table=True):
    """Ticket 38 — triage state for a BinaryFinding.

    Keyed on (binary_id, fingerprint) — triage follows the finding on
    the blob, NOT on any particular target link. A binary linked to
    multiple targets shows the same triage state on every target detail
    page. Reuses the existing VulnState vocabulary (open / confirmed /
    false_positive / accepted) so operators don't learn a new one.

    No FK to binary_findings.id — if the finding row gets regenerated
    (template rename, reaper), triage keyed on the fingerprint still
    applies.
    """

    __tablename__ = "binary_finding_triage"
    __table_args__ = (
        UniqueConstraint(
            "binary_id", "fingerprint", name="uq_binfind_triage_binary_fp"
        ),
        Index("ix_binary_finding_triage_state", "state"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    binary_id: uuid.UUID = SQLField(
        foreign_key="binaries.id", ondelete="CASCADE", index=True
    )
    fingerprint: str = SQLField(max_length=16, index=True)
    state: str = SQLField(max_length=20)
    notes: str | None = text_column()
    decided_by: uuid.UUID | None = SQLField(default=None)
    decided_at: datetime = SQLField(default_factory=utc_now)
    updated_at: datetime = SQLField(default_factory=utc_now)
