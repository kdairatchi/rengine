"""47-05: vulnerabilities.binary_id FK + REGISTRY binary_source rows.

Revision ID: d1e2f3c4d5e6
Revises: c8d0e1f2a3b4
Create Date: 2026-12-28

Adds the binary_id column + index to `vulnerabilities` so advisory-feed
writers (npm bulk advisories, GHSA GraphQL, OSV.dev) have a place to
bind their findings. Nullable: web / port / subdomain findings leave it
null, same as they leave http_asset_id null for infra-only findings.

No change to the `binary_sources` table shape itself — the new enum
values (`REGISTRY` kind + NPMJS/PYPI/DOCKERHUB/GHCR providers) are
plain strings in a varchar column, so the migration only has to add the
FK and index.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d1e2f3c4d5e6"
down_revision = "c8d0e1f2a3b4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vulnerabilities",
        sa.Column("binary_id", sa.Uuid(), nullable=True),
    )
    op.create_foreign_key(
        "fk_vulnerabilities_binary_id_binaries",
        "vulnerabilities",
        "binaries",
        ["binary_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_vulnerabilities_binary_id",
        "vulnerabilities",
        ["binary_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_vulnerabilities_binary_id", table_name="vulnerabilities"
    )
    op.drop_constraint(
        "fk_vulnerabilities_binary_id_binaries",
        "vulnerabilities",
        type_="foreignkey",
    )
    op.drop_column("vulnerabilities", "binary_id")
