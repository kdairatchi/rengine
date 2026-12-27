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
    op.alter_column(
        "binaries",
        "detector_confidence",
        type_=sa.Float(),
        server_default="0.0",
        postgresql_using="CASE WHEN detector_confidence ~ '^[0-9]+\\.?[0-9]*$' "
        "THEN detector_confidence::float ELSE 0.0 END",
    )


def downgrade() -> None:
    op.alter_column(
        "binaries",
        "detector_confidence",
        type_=sa.String(length=16),
        server_default="low",
        postgresql_using="detector_confidence::text",
    )
    op.alter_column(
        "binaries", "original_filename", new_column_name="filename"
    )
