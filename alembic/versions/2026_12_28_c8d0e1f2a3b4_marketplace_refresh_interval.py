"""marketplace_packs.refresh_interval_sec (ticket 44c).

Revision ID: c8d0e1f2a3b4
Revises: b7c9d0e1f2a3
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "c8d0e1f2a3b4"
down_revision = "b7c9d0e1f2a3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "marketplace_packs",
        sa.Column("refresh_interval_sec", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("marketplace_packs", "refresh_interval_sec")
