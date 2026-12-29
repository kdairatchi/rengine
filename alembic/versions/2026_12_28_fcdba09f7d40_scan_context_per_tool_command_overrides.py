"""scan_contexts.per_tool_command_overrides.

Adds a JSON column so an operator can tune WHICH commands a binary
scanner provider runs on a given scan, parallel to the existing
`per_tool_rate_overrides` for rate limits. The parsing + schema of
the dict lives in shared/models/scan_context.py; this migration only
adds the storage.

Default empty-object so existing ScanContext rows load without the
app having to supply the field.

Revision ID: fcdba09f7d40
Revises: ec50a1582e69
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "fcdba09f7d40"
# Phase 2.3 fix(alembic): old revision_id was a6b7c8d9e0f1 (collided
# with marketplace_packs). Reassigned to a SHA-derived id;
# marketplace_packs kept the original. Parent updated from
# d2e3f4a5b6c7 → ec50a1582e69 because both this migration and
# evidence_bundles are dated 2026-12-28 (same commit boundary), while
# binaries_sources_rerun (now the retainer of d2e3f4a5b6c7) is Dec 27
# and belongs to the binaries chain, not the scan-context chain.
down_revision = "ec50a1582e69"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_contexts",
        sa.Column(
            "per_tool_command_overrides",
            postgresql.JSON(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::json"),
        ),
    )


def downgrade() -> None:
    op.drop_column("scan_contexts", "per_tool_command_overrides")
