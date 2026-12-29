"""provider_findings table — Phase 3a persistence for the Phase 1 ProviderFinding shape.

One row per normalized `run`-type provider finding. See
shared/models/provider_finding.py (Phase 3a) and
shared/definitions/provider_finding.py (Phase 1 dataclass — the
authoritative SHAPE).

Fresh 12-hex prefix derived from SHA-256("strix-phase-3a-provider-findings")
to avoid any collision with the three ids that fix(alembic) 310b021
already reserved (fcdba09f7d40, 577d2f2c88a8, ec50a1582e69) and with
the existing simple-hex ids on main.

Revision ID: c1673f5d0f83
Revises: 2eebd071892a
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "c1673f5d0f83"
down_revision = "2eebd071892a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "provider_findings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=2000), nullable=False),
        sa.Column("vuln_class", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("fingerprint", sa.String(length=16), nullable=False),
        sa.Column(
            "confidence",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
        sa.Column(
            "cost_usd",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
        sa.Column(
            "runtime_ms",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column(
            "evidence_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("stderr_tail", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "provider",
            "fingerprint",
            name="uq_provider_findings_provider_fingerprint",
        ),
    )
    op.create_index(
        "ix_provider_findings_run_id",
        "provider_findings",
        ["run_id"],
    )
    op.create_index(
        "ix_provider_findings_target_class",
        "provider_findings",
        ["target", "vuln_class"],
    )
    op.create_index(
        "ix_provider_findings_severity",
        "provider_findings",
        ["severity"],
    )
    op.create_index(
        "ix_provider_findings_created_at",
        "provider_findings",
        ["created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_provider_findings_created_at",
        table_name="provider_findings",
    )
    op.drop_index(
        "ix_provider_findings_severity",
        table_name="provider_findings",
    )
    op.drop_index(
        "ix_provider_findings_target_class",
        table_name="provider_findings",
    )
    op.drop_index(
        "ix_provider_findings_run_id",
        table_name="provider_findings",
    )
    op.drop_table("provider_findings")
