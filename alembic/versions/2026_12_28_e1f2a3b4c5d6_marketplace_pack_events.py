"""Audit log table for MarketplacePack lifecycle events.

Revision ID: e1f2a3b4c5d6
Revises: d9e0f1a2b3c4
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "e1f2a3b4c5d6"
down_revision = "d9e0f1a2b3c4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "marketplace_pack_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("pack_slug", sa.String(length=120), nullable=False),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("from_state", sa.String(length=24), nullable=True),
        sa.Column("to_state", sa.String(length=24), nullable=True),
        sa.Column("actor", sa.String(length=120), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False
        ),
    )
    op.create_index(
        "ix_marketplace_pack_events_slug",
        "marketplace_pack_events",
        ["pack_slug"],
    )
    op.create_index(
        "ix_marketplace_pack_events_created_at",
        "marketplace_pack_events",
        ["created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_marketplace_pack_events_created_at",
        table_name="marketplace_pack_events",
    )
    op.drop_index(
        "ix_marketplace_pack_events_slug",
        table_name="marketplace_pack_events",
    )
    op.drop_table("marketplace_pack_events")
