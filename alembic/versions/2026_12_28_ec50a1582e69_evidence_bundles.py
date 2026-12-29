"""evidence_bundles table (ticket 6).

Revision ID: ec50a1582e69
Revises: d1e2f3c4d5e6
Create Date: 2026-12-28

Backs the researcher-browser upload endpoint added in
api/app/api/v1/evidence.py. Before this migration the model was
only reachable through `SQLModel.metadata.create_all` in tests, so
a production `POST /evidence/ingest` would write the HAR + screens
to disk and then 500 at commit time with "relation
evidence_bundles does not exist". This migration closes that gap.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "ec50a1582e69"
# Phase 2.3 fix(alembic): old revision_id was d2e3f4a5b6c7 (collided
# with binaries_sources_rerun from 2026-12-27). binaries_sources_rerun
# is a day older and is cited by binaries_column_fixes (same
# subsystem), so it kept the original id; this file (Dec 28) was
# reassigned the SHA-derived id. down_revision pointer unchanged:
# evidence_bundles still chains after d1e2f3c4d5e6.
down_revision = "d1e2f3c4d5e6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_bundles",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("targets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "uploader_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "account_label",
            sa.String(length=80),
            nullable=False,
            server_default="",
        ),
        sa.Column("run_id", sa.String(length=100), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("har_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "har_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
        sa.Column(
            "screenshot_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column(
            "screenshot_total_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
        sa.Column("storage_dir", sa.String(length=200), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_evidence_bundles_target", "evidence_bundles", ["target_id"]
    )
    op.create_index(
        "ix_evidence_bundles_uploader",
        "evidence_bundles",
        ["uploader_id"],
    )
    op.create_index(
        "ix_evidence_bundles_har_sha256",
        "evidence_bundles",
        ["har_sha256"],
    )
    op.create_index(
        "ix_evidence_bundles_run_id", "evidence_bundles", ["run_id"]
    )
    op.create_index(
        "ix_evidence_bundles_created_at",
        "evidence_bundles",
        ["created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_evidence_bundles_created_at", table_name="evidence_bundles"
    )
    op.drop_index(
        "ix_evidence_bundles_run_id", table_name="evidence_bundles"
    )
    op.drop_index(
        "ix_evidence_bundles_har_sha256", table_name="evidence_bundles"
    )
    op.drop_index(
        "ix_evidence_bundles_uploader", table_name="evidence_bundles"
    )
    op.drop_index(
        "ix_evidence_bundles_target", table_name="evidence_bundles"
    )
    op.drop_table("evidence_bundles")
