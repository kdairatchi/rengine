"""scan_contexts.per_tool_command_overrides.

Adds a JSON column so an operator can tune WHICH commands a binary
scanner provider runs on a given scan, parallel to the existing
`per_tool_rate_overrides` for rate limits. The parsing + schema of
the dict lives in shared/models/scan_context.py; this migration only
adds the storage.

Default empty-object so existing ScanContext rows load without the
app having to supply the field.

Revision ID: a6b7c8d9e0f1
Revises: d2e3f4a5b6c7
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "a6b7c8d9e0f1"
down_revision = "d2e3f4a5b6c7"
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
