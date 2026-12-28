"""Ticket 44a — Marketplace packs.

A pack catalog an operator browses and installs in one click. The
intake doctor reads install state from here instead of running
docker/which probes every intake.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index, UniqueConstraint
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, text_column
from shared.utils.datetime import utc_now


class MarketplacePackKind(StrEnum):
    DOCKER_IMAGE = "docker_image"
    BINARY = "binary"
    FRIDA_SCRIPT = "frida_script"
    WORDLIST = "wordlist"
    TEMPLATE = "template"
    APK_SAMPLE = "apk_sample"


class MarketplacePackState(StrEnum):
    AVAILABLE = "available"
    INSTALLING = "installing"
    INSTALLED = "installed"
    OUTDATED = "outdated"
    REFRESHING = "refreshing"
    FAILED = "failed"
    DISABLED = "disabled"


MARKETPLACE_PACK_KINDS: tuple[str, ...] = tuple(
    k.value for k in MarketplacePackKind
)
MARKETPLACE_PACK_STATES: tuple[str, ...] = tuple(
    s.value for s in MarketplacePackState
)


class MarketplacePack(SQLModel, table=True):
    __tablename__ = "marketplace_packs"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_marketplace_pack_slug"),
        Index("ix_marketplace_packs_kind", "kind"),
        Index("ix_marketplace_packs_state", "state"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    slug: str = SQLField(max_length=80)
    name: str = SQLField(max_length=120)
    kind: str = SQLField(max_length=24)
    state: str = SQLField(
        default=MarketplacePackState.AVAILABLE.value, max_length=24
    )
    description: str = SQLField(max_length=400)
    source_url: str | None = SQLField(default=None, max_length=1024)
    version: str | None = SQLField(default=None, max_length=80)
    install_recipe: str | None = text_column()
    install_timeout_sec: int = SQLField(default=300)
    refresh_cron: str | None = SQLField(default=None, max_length=80)
    refresh_interval_sec: int | None = SQLField(default=None)
    metadata_json: dict = json_dict()
    last_install_log: str | None = text_column()
    last_error: str | None = text_column()
    created_at: datetime = SQLField(default_factory=utc_now)
    updated_at: datetime = SQLField(default_factory=utc_now)
    installed_at: datetime | None = SQLField(default=None)
    last_refreshed_at: datetime | None = SQLField(default=None)
    next_refresh_at: datetime | None = SQLField(default=None, index=True)
