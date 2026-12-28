"""[sidecar-ok: audit-log table for MarketplacePack state transitions — no stock history row exists, this captures the per-pack timeline for operators.]

One row per lifecycle event on a MarketplacePack. The operator-facing
timeline — who/what caused state to change, and when.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Index
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import text_column
from shared.utils.datetime import utc_now


class MarketplacePackEvent(SQLModel, table=True):
    __tablename__ = "marketplace_pack_events"
    __table_args__ = (
        Index(
            "ix_marketplace_pack_events_slug",
            "pack_slug",
        ),
        Index(
            "ix_marketplace_pack_events_created_at",
            "created_at",
        ),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    pack_slug: str = SQLField(max_length=120)
    event_type: str = SQLField(max_length=40)
    from_state: str | None = SQLField(default=None, max_length=24)
    to_state: str | None = SQLField(default=None, max_length=24)
    actor: str | None = SQLField(default=None, max_length=120)
    message: str | None = text_column()
    created_at: datetime = SQLField(default_factory=utc_now, index=True)
