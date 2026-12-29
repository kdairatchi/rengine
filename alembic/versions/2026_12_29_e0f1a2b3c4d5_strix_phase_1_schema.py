"""Strix Phase 1 schema — provider_type on packs, 9 Decision-A cols on strix_runs.

Merge revision across the FOUR pre-Phase-1 heads so `alembic heads`
prints exactly one line after this applies:

  b6c7d8e9f0a1  scope_indexes_and_storage       (Nov 8)
  c1d2e3f4a5b6  mobile_apps                     (Dec 24)
  f2a3b4c5d6e7  ai_provider_kind_credential_ref (Dec 28)
  f5b6c7d8e9f0  strix_run_binary_id             (Dec 28)

Only two of them (f2a3b4c5d6e7 marketplace AI + f5b6c7d8e9f0 strix_run)
carry changes this feature depends on, but the others would otherwise
stay dangling and `alembic heads` would still print several lines —
an operator's `alembic upgrade head` is then ambiguous. Merging
all four is the one-line fix.

PRE-EXISTING COLLISIONS NOT TOUCHED HERE (separate ticket; moving
them belongs in a `fix(alembic): resolve duplicate revision ids` PR):

  a6b7c8d9e0f1  marketplace_packs  vs  scan_context_per_tool_command_overrides
  c7d8e9f0a1b2  drop_per_row_cascades  vs  scanner_marketplace_and_toggles
  d2e3f4a5b6c7  binaries_sources_rerun  vs  evidence_bundles

Original revision id (a1b2c3d4e5f6) was also a collision with
2026_11_20_a1b2c3d4e5f6_notification_uid.py — renamed to e0f1a2b3c4d5
before commit landed.

No AiConnection seed written here — a schema migration doesn't write
business data. The default AtomicChat connection is seeded by a
separate idempotent service call (see Phase 1 tests) once per fresh
install.

Revision ID: e0f1a2b3c4d5
Revises: b6c7d8e9f0a1, c1d2e3f4a5b6, f2a3b4c5d6e7, f5b6c7d8e9f0
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "e0f1a2b3c4d5"
# Merge the TWO post-fix(alembic) heads so `alembic heads` prints
# exactly one line after this applies. Before kda/fix-alembic the
# fork had 4 pre-collision names here, but 3 of those collided with
# other files (see fix(alembic) commit 310b021) — and 2 of the old
# 4 names (f5b6c7d8e9f0, b6c7d8e9f0a1, c1d2e3f4a5b6) are now
# transitively reachable through the retainer chain of the fix
# (marketplace_packs → f5b6c7d8e9f0, drop_per_row_cascades →
# b6c7d8e9f0a1, binaries_sources_rerun → c1d2e3f4a5b6). Both
# reachable-ancestor names and the explicit heads are captured by
# the two-head tuple below.
down_revision = (
    "f2a3b4c5d6e7",   # ai_provider_kind_credential_ref — leaf of ai-provider chain
    "fcdba09f7d40",   # scan_context_per_tool_command_overrides — leaf of scan-context chain (renamed from a6b7c8d9e0f1 by fix(alembic))
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- marketplace_packs: provider_type + schema_version ----------
    # NOT NULL on provider_type would require every existing row to
    # be backfilled first; we use nullable + server_default + an
    # explicit UPDATE so a partial migration is safe to re-run.
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "provider_type",
            sa.String(length=16),
            nullable=True,
            server_default="blob",
        ),
    )
    op.add_column(
        "marketplace_packs",
        sa.Column(
            "schema_version",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    # Backfill every pre-Phase-1 row — the column default covers new
    # inserts but existing rows take NULL until we touch them.
    op.execute(
        "UPDATE marketplace_packs "
        "SET provider_type = 'blob' "
        "WHERE provider_type IS NULL"
    )

    # --- strix_runs: Decision A columns -----------------------------
    op.add_column(
        "strix_runs",
        sa.Column(
            "campaign_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "provider",
            sa.String(length=24),
            nullable=False,
            server_default="strix",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "scope_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "config_hash",
            sa.String(length=64),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "spent_usd",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "tokens_in",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "tokens_out",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "audit_log_path",
            sa.String(length=1024),
            nullable=True,
        ),
    )
    op.add_column(
        "strix_runs",
        sa.Column(
            "findings_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.create_index(
        "ix_strix_runs_campaign",
        "strix_runs",
        ["campaign_id"],
    )
    op.create_index(
        "ix_strix_runs_provider",
        "strix_runs",
        ["provider"],
    )


def downgrade() -> None:
    op.drop_index("ix_strix_runs_provider", table_name="strix_runs")
    op.drop_index("ix_strix_runs_campaign", table_name="strix_runs")
    for col in (
        "findings_count",
        "audit_log_path",
        "tokens_out",
        "tokens_in",
        "spent_usd",
        "config_hash",
        "scope_snapshot",
        "provider",
        "campaign_id",
    ):
        op.drop_column("strix_runs", col)
    op.drop_column("marketplace_packs", "schema_version")
    op.drop_column("marketplace_packs", "provider_type")
