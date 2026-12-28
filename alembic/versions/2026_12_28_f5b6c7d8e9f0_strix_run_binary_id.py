"""strix_runs.binary_id (ticket 40c).

Revision ID: f5b6c7d8e9f0
Revises: e2f3a4b5c6d7
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "f5b6c7d8e9f0"
down_revision = "e2f3a4b5c6d7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "strix_runs",
        sa.Column(
            "binary_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
    )
    op.create_index(
        "ix_strix_runs_binary", "strix_runs", ["binary_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_strix_runs_binary", table_name="strix_runs")
    op.drop_column("strix_runs", "binary_id")
