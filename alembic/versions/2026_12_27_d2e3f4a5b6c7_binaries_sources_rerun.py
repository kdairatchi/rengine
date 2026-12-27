"""binaries + binary_sources + binary_target_links + rerun fields

Three ticket additions in one migration:
- ticket 12a: `binaries` + `binary_target_links` tables (content-addressed
  storage of uploaded blobs, many-to-many to targets)
- ticket 33: `binary_sources` table (source/release/store links per blob)
- ticket 19b: `capability_name` + `comparison_sha256` columns on
  `investigation_plans` (so capability reruns ride the same approval queue
  as replay/check plans)

Revision ID: d2e3f4a5b6c7
Revises: c1d2e3f4a5b6
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d2e3f4a5b6c7"
down_revision: str | None = "c1d2e3f4a5b6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ---------- ticket 12a: binaries + link table ----------
    op.create_table(
        "binaries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("sha256", sa.String(length=64), nullable=False, unique=True),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("arch", sa.String(length=32), nullable=False, server_default=""),
        sa.Column(
            "filename", sa.String(length=255), nullable=False, server_default=""
        ),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "has_debug_info", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column(
            "is_stripped", sa.Boolean(), nullable=False, server_default=sa.true()
        ),
        sa.Column(
            "detector_confidence",
            sa.String(length=16),
            nullable=False,
            server_default="low",
        ),
        sa.Column("detector_reasons", sa.JSON(), nullable=True),
        sa.Column("slices", sa.JSON(), nullable=True),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_binaries_sha256", "binaries", ["sha256"], unique=True)
    op.create_index("ix_binaries_kind", "binaries", ["kind"])

    op.create_table(
        "binary_target_links",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "binary_id",
            sa.Uuid(),
            sa.ForeignKey("binaries.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_id",
            sa.Uuid(),
            sa.ForeignKey("targets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "origin", sa.String(length=32), nullable=False, server_default="upload"
        ),
        sa.Column(
            "linked_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "binary_id", "target_id", name="uq_binary_target_links_pair"
        ),
    )
    op.create_index(
        "ix_binary_target_links_binary", "binary_target_links", ["binary_id"]
    )
    op.create_index(
        "ix_binary_target_links_target", "binary_target_links", ["target_id"]
    )

    # ---------- ticket 33: binary_sources ----------
    op.create_table(
        "binary_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "binary_id",
            sa.Uuid(),
            sa.ForeignKey("binaries.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column(
            "confidence",
            sa.String(length=32),
            nullable=False,
            server_default="auto_detected",
        ),
        sa.Column("added_by", sa.String(length=64), nullable=True),
        sa.Column(
            "added_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "binary_id", "url", name="uq_binary_sources_binary_url"
        ),
    )
    op.create_index("ix_binary_sources_binary", "binary_sources", ["binary_id"])
    op.create_index("ix_binary_sources_kind", "binary_sources", ["kind"])

    # ---------- ticket 19b: capability rerun fields on plans ----------
    op.add_column(
        "investigation_plans",
        sa.Column("capability_name", sa.String(length=120), nullable=True),
    )
    op.add_column(
        "investigation_plans",
        sa.Column("comparison_sha256", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("investigation_plans", "comparison_sha256")
    op.drop_column("investigation_plans", "capability_name")
    op.drop_index("ix_binary_sources_kind", table_name="binary_sources")
    op.drop_index("ix_binary_sources_binary", table_name="binary_sources")
    op.drop_table("binary_sources")
    op.drop_index(
        "ix_binary_target_links_target", table_name="binary_target_links"
    )
    op.drop_index(
        "ix_binary_target_links_binary", table_name="binary_target_links"
    )
    op.drop_table("binary_target_links")
    op.drop_index("ix_binaries_kind", table_name="binaries")
    op.drop_index("ix_binaries_sha256", table_name="binaries")
    op.drop_table("binaries")
