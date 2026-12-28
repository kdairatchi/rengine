"""playbooks + playbook_runs (ticket 45a).

Revision ID: b7c9d0e1f2a3
Revises: a6b7c8d9e0f1
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "b7c9d0e1f2a3"
down_revision = "a6b7c8d9e0f1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "playbooks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "project_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column(
            "description",
            sa.String(length=400),
            nullable=False,
            server_default="",
        ),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "steps_json",
            postgresql.JSON(),
            nullable=False,
            server_default="[]",
        ),
        sa.Column(
            "on_step_fail",
            sa.String(length=16),
            nullable=False,
            server_default="abort",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "project_id", "slug", name="uq_playbook_project_slug"
        ),
    )
    op.create_index(
        "ix_playbooks_project", "playbooks", ["project_id"]
    )

    op.create_table(
        "playbook_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "playbook_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column(
            "project_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "state",
            sa.String(length=16),
            nullable=False,
            server_default="queued",
        ),
        sa.Column(
            "step_results_json",
            postgresql.JSON(),
            nullable=False,
            server_default="[]",
        ),
        sa.Column(
            "context_json",
            postgresql.JSON(),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "finished_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_playbook_runs_playbook", "playbook_runs", ["playbook_id"]
    )
    op.create_index(
        "ix_playbook_runs_project", "playbook_runs", ["project_id"]
    )
    op.create_index(
        "ix_playbook_runs_state", "playbook_runs", ["state"]
    )


def downgrade() -> None:
    op.drop_index("ix_playbook_runs_state", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_project", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_playbook", table_name="playbook_runs")
    op.drop_table("playbook_runs")
    op.drop_index("ix_playbooks_project", table_name="playbooks")
    op.drop_table("playbooks")
