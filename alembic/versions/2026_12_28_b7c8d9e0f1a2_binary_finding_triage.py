"""binary_finding_triage table (ticket 38).

Revision ID: b7c8d9e0f1a2
Revises: f4a5b6c7d8e9
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "b7c8d9e0f1a2"
down_revision = "f4a5b6c7d8e9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "binary_finding_triage",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "binary_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("binaries.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("fingerprint", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("decided_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "decided_at",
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
            "binary_id", "fingerprint", name="uq_binfind_triage_binary_fp"
        ),
    )
    op.create_index(
        "ix_binary_finding_triage_binary_id",
        "binary_finding_triage",
        ["binary_id"],
    )
    op.create_index(
        "ix_binary_finding_triage_fingerprint",
        "binary_finding_triage",
        ["fingerprint"],
    )
    op.create_index(
        "ix_binary_finding_triage_state", "binary_finding_triage", ["state"]
    )


def downgrade() -> None:
    op.drop_index(
        "ix_binary_finding_triage_state", table_name="binary_finding_triage"
    )
    op.drop_index(
        "ix_binary_finding_triage_fingerprint",
        table_name="binary_finding_triage",
    )
    op.drop_index(
        "ix_binary_finding_triage_binary_id",
        table_name="binary_finding_triage",
    )
    op.drop_table("binary_finding_triage")
