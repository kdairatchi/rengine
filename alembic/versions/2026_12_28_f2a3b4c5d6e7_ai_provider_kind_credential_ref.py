"""AI_PROVIDER kind + marketplace_packs.credential_ref foreign key.

Revision ID: f2a3b4c5d6e7
Revises: e1f2a3b4c5d6
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "f2a3b4c5d6e7"
down_revision = "e1f2a3b4c5d6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # AI_PROVIDER enum value is represented as a plain string in the `kind`
    # column — no DDL change needed for the enum itself. The migration
    # only adds the credential_ref foreign key that AI packs populate.
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "credential_ref",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("ai_connections.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index(
        "ix_marketplace_packs_credential_ref",
        "marketplace_packs",
        ["credential_ref"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_marketplace_packs_credential_ref",
        table_name="marketplace_packs",
    )
    op.drop_column("marketplace_packs", "credential_ref")
