"""StrixRun.view_port column — Phase 4-08 `strix view` sidecar reuse.

Operator review note (2026-12-29): the native `strix view <RUN>` CLI
command runs a web UI over `./strix_runs/<name>/` for live or finished
runs. Phase 4 reuses it in a sidecar container (shared volume, iframe
proxied by rengine with auth) instead of rebuilding the agent graph.
The sidecar binds a port allocated per run; that port is stored here
so rengine's FastAPI reverse-proxy knows where to forward.

Fresh 12-hex prefix derived from SHA-256(strix-phase-2-view) to avoid
the long tail of simple-hex collisions on main (a6b7c8d9e0f1,
c7d8e9f0a1b2, d2e3f4a5b6c7, a1b2c3d4e5f6, b2c3d4e5f6a7 all taken).

Revision ID: 2eebd071892a
Revises: f1a2b3c4d5e6
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "2eebd071892a"
down_revision = "f1a2b3c4d5e6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "strix_runs",
        sa.Column(
            "view_port",
            sa.Integer(),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("strix_runs", "view_port")
