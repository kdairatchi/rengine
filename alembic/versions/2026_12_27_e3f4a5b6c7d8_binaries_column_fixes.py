"""binaries: rename filename→original_filename, detector_confidence as Float

The previous migration landed with columns that don't match the Binary
SQLModel. `filename` must be `original_filename`; `detector_confidence`
is a Float on the model (0.0 default), not a short String.

Safe to run: binaries + binary_target_links + binary_sources were all
empty before this migration (no uploads yet), so column changes don't
need data migration.

Revision ID: e3f4a5b6c7d8
Revises: d2e3f4a5b6c7
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e3f4a5b6c7d8"
down_revision: str | None = "d2e3f4a5b6c7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("binaries", "filename", new_column_name="original_filename")
    # Table is empty before this point — no data to preserve. Drop + add
    # keeps us out of asyncpg's USING-cast quirks against a varchar column.
    op.drop_column("binaries", "detector_confidence")
    op.add_column(
        "binaries",
        sa.Column(
            "detector_confidence",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
    )


def downgrade() -> None:
    op.drop_column("binaries", "detector_confidence")
    op.add_column(
        "binaries",
        sa.Column(
            "detector_confidence",
            sa.String(length=16),
            nullable=False,
            server_default="low",
        ),
    )
    op.alter_column(
        "binaries", "original_filename", new_column_name="filename"
    )
