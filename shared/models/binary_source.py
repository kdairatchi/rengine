"""BinarySource — links from a Binary blob to its upstream source /
release artifact / store listing.

Zero-or-more sources per Binary. In the UI, each `kind` renders as a
chip: present = clickable, absent = greyed out.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import Column, DateTime, UniqueConstraint
from sqlmodel import Field, SQLModel


class BinarySourceKind(StrEnum):
    SOURCE_REPO = "source_repo"
    RELEASE_BINARY = "release_binary"
    INSTALLER = "installer"
    APK_STORE = "apk_store"
    MIRROR = "mirror"
    VENDOR_SITE = "vendor_site"
    # Added 47-05: package registry entries (npm, pypi, docker, ghcr).
    # Different from SOURCE_REPO: a registry hosts the built artifact, not
    # the source tree. A package can have both (npm tarball + GitHub repo).
    REGISTRY = "registry"


class BinarySourceProvider(StrEnum):
    GITHUB = "github"
    GITLAB = "gitlab"
    PLAYSTORE = "playstore"
    APKMIRROR = "apkmirror"
    APKPURE = "apkpure"
    CRATES_IO = "crates_io"
    NPMJS = "npmjs"
    PYPI = "pypi"
    DOCKERHUB = "dockerhub"
    GHCR = "ghcr"
    VENDOR = "vendor"
    UNKNOWN = "unknown"


class BinarySourceConfidence(StrEnum):
    AUTO_DETECTED = "auto_detected"
    OPERATOR_VERIFIED = "operator_verified"


# Every kind the UI should render as a chip, in display order. A kind
# without a row for a given Binary is a greyed-out chip.
UI_CHIP_KINDS: tuple[BinarySourceKind, ...] = (
    BinarySourceKind.SOURCE_REPO,
    BinarySourceKind.RELEASE_BINARY,
    BinarySourceKind.REGISTRY,
    BinarySourceKind.INSTALLER,
    BinarySourceKind.APK_STORE,
    BinarySourceKind.VENDOR_SITE,
    BinarySourceKind.MIRROR,
)


class BinarySource(SQLModel, table=True):
    __tablename__ = "binary_sources"
    __table_args__ = (
        UniqueConstraint("binary_id", "url", name="uq_binary_sources_binary_url"),
    )

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    binary_id: uuid.UUID = Field(foreign_key="binaries.id", index=True)
    kind: str = Field(max_length=32, index=True)
    provider: str = Field(max_length=32)
    url: str = Field(max_length=2048)
    confidence: str = Field(
        default=BinarySourceConfidence.AUTO_DETECTED.value, max_length=32
    )
    added_by: str | None = Field(default=None, max_length=64)
    added_at: datetime = Field(
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )
