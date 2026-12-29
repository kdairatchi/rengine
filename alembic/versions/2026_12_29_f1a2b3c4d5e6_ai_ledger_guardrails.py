"""Decision D ledger guardrails — is_local + price provenance.

Follows the Phase 1 merge migration (e0f1a2b3c4d5). Operator's four
guardrails for the cross-provider cost ledger were:

  1. Nullable prices — AiCall.cost_usd/input_per_mtok ALREADY nullable. ✓
  2. Price provenance — AiConnection needs price_source + price_effective_at.
  3. Per-call granularity — AiCall.source_kind + source_id ALREADY present. ✓
  4. Local cost seed — AiConnection needs is_local to distinguish
     cost=0 "local by design" from cost=0 "unknown".

Only 2 + 4 need columns; this migration adds exactly those.

AiPrice gets a parallel pair (effective_at + source) so the catalog
refresher can record WHEN a price was written and from WHICH source;
same shape on both tables keeps the "price is stale" UI logic one
expression.

Revision ID: f1a2b3c4d5e6
Revises: e0f1a2b3c4d5
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "f1a2b3c4d5e6"
down_revision = "e0f1a2b3c4d5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # AiConnection: is_local flag so cost=0 on an AiCall from this
    # connection is INTENTIONAL (local model, no tokens cost), not
    # "unknown". NOT NULL with a server_default so every existing row
    # defaults to False (paid connection) — safe for pre-Phase-1 rows
    # since every one of them was a paid connection.
    op.add_column(
        "ai_connections",
        sa.Column(
            "is_local",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        "ai_connections",
        sa.Column(
            "price_source",
            sa.String(length=16),
            nullable=True,
        ),
    )
    op.add_column(
        "ai_connections",
        sa.Column(
            "price_effective_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )

    # AiPrice: effective_at + source so the catalog can be audited
    # ("why does my dashboard think Claude Opus 5.6 costs $X/Mtok").
    op.add_column(
        "ai_prices",
        sa.Column(
            "effective_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )
    op.add_column(
        "ai_prices",
        sa.Column(
            "source",
            sa.String(length=16),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("ai_prices", "source")
    op.drop_column("ai_prices", "effective_at")
    op.drop_column("ai_connections", "price_effective_at")
    op.drop_column("ai_connections", "price_source")
    op.drop_column("ai_connections", "is_local")
