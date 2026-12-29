"""StrixRun cost columns Float → Numeric(12, 6) — Phase 1 oversight carry.

Phase 1's `strix_runs` migration set `max_budget_usd` and
`spent_usd` as `DOUBLE PRECISION` (Float). Per Phase 3a.1 operator
review, Decimal money is a hard requirement:

  "Float accumulation over thousands of rows → cost dashboard
   drifts, Phase 5-04 correlation double-counts, and the Phase 6-01
   audit log reconciliation fails silently. Use Numeric(12, 6)."

Phase 3a landed this fix on the Phase 3a `provider_findings` table
(fresh table, no data), but deferred the StrixRun column change
because it would touch every Phase 1 writer. This migration closes
that gap BEFORE 3b-β starts writing rows — the operator-chosen
window where the migration is still free.

Fresh 12-hex prefix derived from
SHA-256("strix-phase-3b-alpha-strixrun-numeric-cost") to avoid any
collision with the ids already reserved on earlier branches.

Revision ID: 59d3eedd3a7e
Revises: c1673f5d0f83
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "59d3eedd3a7e"
down_revision = "c1673f5d0f83"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ALTER COLUMN ... TYPE NUMERIC(12,6) USING column::numeric.
    # The USING clause is required by Postgres when changing the
    # type class; even for an empty table it must parse. Default
    # cast from DOUBLE PRECISION to NUMERIC is lossy for extreme
    # floats but exact for anything within [0, 100] (the API cap).
    op.alter_column(
        "strix_runs",
        "max_budget_usd",
        existing_type=sa.Float(),
        type_=sa.Numeric(precision=12, scale=6),
        existing_nullable=False,
        existing_server_default=sa.text("2.0"),
        server_default=sa.text("2"),
        postgresql_using="max_budget_usd::numeric(12, 6)",
    )
    op.alter_column(
        "strix_runs",
        "spent_usd",
        existing_type=sa.Float(),
        type_=sa.Numeric(precision=12, scale=6),
        existing_nullable=False,
        existing_server_default=sa.text("0.0"),
        server_default=sa.text("0"),
        postgresql_using="spent_usd::numeric(12, 6)",
    )


def downgrade() -> None:
    # Numeric → DOUBLE PRECISION is a trivial cast; default string
    # restored to match the Phase 1 migration.
    op.alter_column(
        "strix_runs",
        "spent_usd",
        existing_type=sa.Numeric(precision=12, scale=6),
        type_=sa.Float(),
        existing_nullable=False,
        existing_server_default=sa.text("0"),
        server_default=sa.text("0.0"),
        postgresql_using="spent_usd::double precision",
    )
    op.alter_column(
        "strix_runs",
        "max_budget_usd",
        existing_type=sa.Numeric(precision=12, scale=6),
        type_=sa.Float(),
        existing_nullable=False,
        existing_server_default=sa.text("2"),
        server_default=sa.text("2.0"),
        postgresql_using="max_budget_usd::double precision",
    )
