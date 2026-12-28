"""Container-run metrics + template-source packs.

  1. artifact_provider_runs gains cpu_pct_peak, rss_bytes_peak,
     container_name.
  2. (No schema change for TEMPLATE_SOURCE — it's a new enum value,
     not a new column. Postgres accepts string values for the kind
     column since it's a varchar, not an enum type.)

Revision ID: d9e0f1a2b3c4
Revises: c7d8e9f0a1b2
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "d9e0f1a2b3c4"
down_revision = "c7d8e9f0a1b2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "artifact_provider_runs",
        sa.Column(
            "cpu_pct_peak",
            sa.Float(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "artifact_provider_runs",
        sa.Column(
            "rss_bytes_peak",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "artifact_provider_runs",
        sa.Column(
            "container_name", sa.String(length=120), nullable=True
        ),
    )


def downgrade() -> None:
    op.drop_column("artifact_provider_runs", "container_name")
    op.drop_column("artifact_provider_runs", "rss_bytes_peak")
    op.drop_column("artifact_provider_runs", "cpu_pct_peak")
