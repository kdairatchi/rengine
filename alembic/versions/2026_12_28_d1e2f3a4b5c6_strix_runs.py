"""strix_runs table (ticket 40b).

Revision ID: d1e2f3a4b5c6
Revises: c8d9e0f1a2b3
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "d1e2f3a4b5c6"
down_revision = "c8d9e0f1a2b3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "strix_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("target", sa.String(length=2000), nullable=False),
        sa.Column(
            "state",
            sa.String(length=20),
            nullable=False,
            server_default="queued",
        ),
        sa.Column(
            "ai_connection_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        sa.Column(
            "project_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        sa.Column(
            "max_budget_usd",
            sa.Float(),
            nullable=False,
            server_default="2.0",
        ),
        sa.Column(
            "max_turns",
            sa.Integer(),
            nullable=False,
            server_default="50",
        ),
        sa.Column("instruction", sa.Text(), nullable=True),
        sa.Column(
            "result_json",
            postgresql.JSON(),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("stderr_tail", sa.Text(), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "finished_at", sa.DateTime(timezone=True), nullable=True
        ),
    )
    op.create_index("ix_strix_runs_state", "strix_runs", ["state"])
    op.create_index(
        "ix_strix_runs_connection", "strix_runs", ["ai_connection_id"]
    )
    op.create_index("ix_strix_runs_project", "strix_runs", ["project_id"])
    op.create_index("ix_strix_runs_created_at", "strix_runs", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_strix_runs_created_at", table_name="strix_runs")
    op.drop_index("ix_strix_runs_project", table_name="strix_runs")
    op.drop_index("ix_strix_runs_connection", table_name="strix_runs")
    op.drop_index("ix_strix_runs_state", table_name="strix_runs")
    op.drop_table("strix_runs")
