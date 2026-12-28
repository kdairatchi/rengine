"""binary_findings table (ticket 35).

Revision ID: f4a5b6c7d8e9
Revises: e3f4a5b6c7d8
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "f4a5b6c7d8e9"
down_revision = "e3f4a5b6c7d8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "binary_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "binary_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("binaries.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("capability_name", sa.String(length=120), nullable=False),
        sa.Column("template_id", sa.String(length=200), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("matched_at", sa.String(length=2000), nullable=False),
        sa.Column("fingerprint", sa.String(length=16), nullable=False),
        sa.Column("cwe_ids", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("cve_ids", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "binary_id", "fingerprint", name="uq_binfind_binary_fp"
        ),
    )
    op.create_index(
        "ix_binary_findings_binary_id", "binary_findings", ["binary_id"]
    )
    op.create_index(
        "ix_binary_findings_template", "binary_findings", ["template_id"]
    )
    op.create_index(
        "ix_binary_findings_severity", "binary_findings", ["severity"]
    )


def downgrade() -> None:
    op.drop_index("ix_binary_findings_severity", table_name="binary_findings")
    op.drop_index("ix_binary_findings_template", table_name="binary_findings")
    op.drop_index("ix_binary_findings_binary_id", table_name="binary_findings")
    op.drop_table("binary_findings")
