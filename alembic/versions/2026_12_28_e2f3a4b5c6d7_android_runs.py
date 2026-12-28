"""android_runs table (ticket 42).

Revision ID: e2f3a4b5c6d7
Revises: d1e2f3a4b5c6
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "e2f3a4b5c6d7"
down_revision = "d1e2f3a4b5c6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "android_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("binary_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "state",
            sa.String(length=20),
            nullable=False,
            server_default="queued",
        ),
        sa.Column(
            "runtime",
            sa.String(length=20),
            nullable=False,
            server_default="stub",
        ),
        sa.Column(
            "project_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        sa.Column(
            "frida_scripts",
            postgresql.JSON(),
            nullable=False,
            server_default="[]",
        ),
        sa.Column("test_plan", sa.Text(), nullable=True),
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
    op.create_index("ix_android_runs_state", "android_runs", ["state"])
    op.create_index("ix_android_runs_binary", "android_runs", ["binary_id"])
    op.create_index("ix_android_runs_project", "android_runs", ["project_id"])
    op.create_index("ix_android_runs_created_at", "android_runs", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_android_runs_created_at", table_name="android_runs")
    op.drop_index("ix_android_runs_project", table_name="android_runs")
    op.drop_index("ix_android_runs_binary", table_name="android_runs")
    op.drop_index("ix_android_runs_state", table_name="android_runs")
    op.drop_table("android_runs")
