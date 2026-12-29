"""Scanner marketplace extensions.

Three changes in one migration — all four touch the artifact-scanner
control plane and belong on the same commit boundary:

  1. marketplace_packs gains health_status / health_message /
     last_health_check_at (live-doctor fields).
  2. scan_contexts gains scanner_toggles (per-scan opt-in/opt-out
     keyed by provider capability_name).
  3. New table artifact_provider_runs — one row per provider
     invocation — backing data for the space-logs view.

Revision ID: 577d2f2c88a8
Revises: a6b7c8d9e0f1
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "577d2f2c88a8"
# Phase 2.3 fix(alembic): old revision_id was c7d8e9f0a1b2 (collided
# with drop_per_row_cascades from 2026-11-08). drop_per_row_cascades
# is older by ~7 weeks and chains to the stable DAG, so it kept the
# original id; this file (Dec 28, marketplace-infra follow-up) was
# reassigned the SHA-derived id. down_revision pointer unchanged:
# scanner_marketplace_and_toggles correctly chains after
# marketplace_packs (which retained a6b7c8d9e0f1).
down_revision = "a6b7c8d9e0f1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1 — live-doctor columns on marketplace_packs
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "health_status",
            sa.String(length=24),
            nullable=False,
            server_default="unknown",
        ),
    )
    op.add_column(
        "marketplace_packs",
        sa.Column("health_message", sa.String(length=400), nullable=True),
    )
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "last_health_check_at", sa.DateTime(timezone=True), nullable=True
        ),
    )

    # 2 — scanner_toggles column on scan_contexts
    op.add_column(
        "scan_contexts",
        sa.Column(
            "scanner_toggles",
            postgresql.JSON(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::json"),
        ),
    )

    # 3 — artifact_provider_runs table (space logs)
    op.create_table(
        "artifact_provider_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "capability_name", sa.String(length=120), nullable=False
        ),
        sa.Column("binary_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False
        ),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("error", sa.String(length=400), nullable=True),
        sa.Column("log_tail", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False
        ),
    )
    op.create_index(
        "ix_artifact_provider_runs_scan",
        "artifact_provider_runs",
        ["scan_id"],
    )
    op.create_index(
        "ix_artifact_provider_runs_capability",
        "artifact_provider_runs",
        ["capability_name"],
    )
    op.create_index(
        "ix_artifact_provider_runs_binary",
        "artifact_provider_runs",
        ["binary_sha256"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_artifact_provider_runs_binary", table_name="artifact_provider_runs"
    )
    op.drop_index(
        "ix_artifact_provider_runs_capability",
        table_name="artifact_provider_runs",
    )
    op.drop_index(
        "ix_artifact_provider_runs_scan", table_name="artifact_provider_runs"
    )
    op.drop_table("artifact_provider_runs")
    op.drop_column("scan_contexts", "scanner_toggles")
    op.drop_column("marketplace_packs", "last_health_check_at")
    op.drop_column("marketplace_packs", "health_message")
    op.drop_column("marketplace_packs", "health_status")
