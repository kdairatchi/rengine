"""provider_findings table — Phase 3a persistence for the Phase 1 ProviderFinding shape.

One row per normalized `run`-type provider finding. See
shared/models/provider_finding.py (Phase 3a) and
shared/definitions/provider_finding.py (Phase 1 dataclass — the
authoritative SHAPE).

Phase 3a review fixes applied in-place (migration on an empty
table is free; the branch hasn't merged):

- UNIQUE now (run_id, provider, fingerprint) — per-run dedup only,
  so Phase 5-05 diff mode + Phase 5-02 cross-run correlation keep
  history.
- cost_usd Numeric(12, 6) — not Float. Decimal money.
- vuln_class VARCHAR(64) — not 32. Room for verbose class strings.
- CHECK constraints on severity + confidence range.
- suppressed BOOL + suppressed_reason TEXT for Phase 6-01.
- created_at server_default now() so DB sets it, not the app.
- Two cross-run indexes for timelines + historical-occurrences.

Fresh 12-hex prefix derived from SHA-256("strix-phase-3a-provider-findings")
to avoid any collision with the three ids that fix(alembic) 310b021
reserved (fcdba09f7d40, 577d2f2c88a8, ec50a1582e69) and with the
existing simple-hex ids on main.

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
        sa.Column("vuln_class", sa.String(length=64), nullable=False),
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
            sa.Numeric(precision=12, scale=6),
            nullable=False,
            server_default="0",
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
            "suppressed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("suppressed_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "run_id",
            "provider",
            "fingerprint",
            name="uq_provider_findings_run_provider_fp",
        ),
        sa.CheckConstraint(
            "severity IN ('critical','high','medium','low','info','unknown')",
            name="ck_provider_findings_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_provider_findings_confidence_range",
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
    op.create_index(
        "ix_provider_findings_provider_created",
        "provider_findings",
        ["provider", "created_at"],
    )
    op.create_index(
        "ix_provider_findings_provider_fp_created",
        "provider_findings",
        ["provider", "fingerprint", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_provider_findings_provider_fp_created",
        table_name="provider_findings",
    )
    op.drop_index(
        "ix_provider_findings_provider_created",
        table_name="provider_findings",
    )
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
