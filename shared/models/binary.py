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
