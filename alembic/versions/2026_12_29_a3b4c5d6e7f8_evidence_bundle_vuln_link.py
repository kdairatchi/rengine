"""evidence_bundles.vulnerability_id — link bundles to a specific finding (T-106).

Revision ID: a3b4c5d6e7f8
Revises: 59d3eedd3a7e
Create Date: 2026-12-29

A nullable FK to vulnerabilities.id so a researcher-uploaded bundle (HAR +
screenshots) can be attached to one specific finding on the detail sheet.
ON DELETE SET NULL because bundles are researcher-owned and must outlive
a vuln that was retriaged or purged — the evidence still belongs to its
target + run, just no longer carries a per-finding pointer.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "a3b4c5d6e7f8"
down_revision = "59d3eedd3a7e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "evidence_bundles",
        sa.Column(
            "vulnerability_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
    )
    op.create_foreign_key(
        "fk_evidence_bundles_vulnerability_id",
        "evidence_bundles",
        "vulnerabilities",
        ["vulnerability_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_evidence_bundles_vulnerability_id",
        "evidence_bundles",
        ["vulnerability_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_evidence_bundles_vulnerability_id",
        table_name="evidence_bundles",
    )
    op.drop_constraint(
        "fk_evidence_bundles_vulnerability_id",
        "evidence_bundles",
        type_="foreignkey",
    )
    op.drop_column("evidence_bundles", "vulnerability_id")
