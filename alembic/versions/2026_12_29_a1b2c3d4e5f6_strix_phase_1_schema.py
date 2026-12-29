"""Strix Phase 1 schema — provider_type on packs, 9 Decision-A cols on strix_runs.

Merge revision across the two Dec 28 heads (f2a3b4c5d6e7 marketplace
AI_PROVIDER + f5b6c7d8e9f0 strix_run.binary_id). No AiConnection seed
written here — a schema migration doesn't write business data. The
default AtomicChat connection is seeded by a separate idempotent
service call (see Phase 1 tests) once per fresh install.

Revision ID: a1b2c3d4e5f6
Revises: f2a3b4c5d6e7, f5b6c7d8e9f0
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "a1b2c3d4e5f6"
# Merge both pre-Phase-1 heads so Phase 1 is a single forward move
# for anyone upgrading from either lineage. If more heads appear
# before this ships, extend the tuple.
down_revision = ("f2a3b4c5d6e7", "f5b6c7d8e9f0")
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- marketplace_packs: provider_type + schema_version ----------
    # NOT NULL on provider_type would require every existing row to
    # be backfilled first; we use nullable + server_default + an
    # explicit UPDATE so a partial migration is safe to re-run.
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "provider_type",
            sa.String(length=16),
            nullable=True,
            server_default="blob",
        ),
    )
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "schema_version",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    # Backfill every pre-Phase-1 row — the column default covers new
    # inserts but existing rows take NULL until we touch them.
    op.execute(
        "UPDATE marketplace_packs "
        "SET provider_type = 'blob' "
        "WHERE provider_type IS NULL"
    )

    # --- strix_runs: Decision A columns -----------------------------
    op.add_column(
        "strix_runs",
        sa.Column(
            "campaign_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "provider",
            sa.String(length=24),
            nullable=False,
            server_default="strix",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "scope_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "config_hash",
            sa.String(length=64),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "spent_usd",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "tokens_in",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "tokens_out",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "audit_log_path",
            sa.String(length=1024),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "findings_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.create_index(
        "ix_strix_runs_campaign",
        "strix_runs",
        ["campaign_id"],
    )
    op.create_index(
        "ix_strix_runs_provider",
        "strix_runs",
        ["provider"],
    )


def downgrade() -> None:
    op.drop_index("ix_strix_runs_provider", table_name="strix_runs")
    op.drop_index("ix_strix_runs_campaign", table_name="strix_runs")
    for col in (
        "findings_count",
        "audit_log_path",
        "tokens_out",
        "tokens_in",
        "spent_usd",
        "config_hash",
        "scope_snapshot",
        "provider",
        "campaign_id",
    ):
        op.drop_column("strix_runs", col)
    op.drop_column("marketplace_packs", "schema_version")
    op.drop_column("marketplace_packs", "provider_type")
