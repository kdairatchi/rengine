"""binary_findings.project_id denorm (ticket 36).

Revision ID: c8d9e0f1a2b3
Revises: b7c8d9e0f1a2
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "c8d9e0f1a2b3"
down_revision = "b7c8d9e0f1a2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "binary_findings",
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(
        "ix_binary_findings_project", "binary_findings", ["project_id"]
    )
    # Backfill: first-project-wins for existing rows.
    op.execute(
        """
        UPDATE binary_findings bf
        SET project_id = sub.project_id
        FROM (
            SELECT DISTINCT ON (btl.binary_id)
                   btl.binary_id, t.project_id
            FROM binary_target_links btl
            JOIN targets t ON t.id = btl.target_id
            ORDER BY btl.binary_id, btl.linked_at NULLS LAST, t.project_id
        ) sub
        WHERE bf.binary_id = sub.binary_id
          AND bf.project_id IS NULL
        """
    )


def downgrade() -> None:
    op.drop_index("ix_binary_findings_project", table_name="binary_findings")
    op.drop_column("binary_findings", "project_id")
