"""marketplace_packs + seed catalog (ticket 44a).

Revision ID: a6b7c8d9e0f1
Revises: f5b6c7d8e9f0
Create Date: 2026-12-28
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "a6b7c8d9e0f1"
down_revision = "f5b6c7d8e9f0"
branch_labels = None
depends_on = None


_SEED = [
    (
        "strix",
        "Strix AI Pentester",
        "binary",
        "LiteLLM-backed autonomous pentester — source audit + URL mode.",
        "https://github.com/usestrix/strix",
        "pip install strix-agent",
        600,
    ),
    (
        "redroid",
        "Redroid Android Runtime",
        "docker_image",
        "Headless Android emulator in a container; required for APK dynamic analysis.",
        "https://github.com/remote-android/redroid-doc",
        "docker pull redroid/redroid:11.0.0_64only-latest",
        1200,
    ),
    (
        "mobsf",
        "MobSF Mobile Security",
        "docker_image",
        "Mobile Security Framework — static + dynamic APK/IPA analysis API.",
        "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
        "docker pull opensecurity/mobile-security-framework-mobsf:latest",
        1200,
    ),
    (
        "nuclei-templates",
        "Nuclei Templates",
        "template",
        "Official ProjectDiscovery nuclei-templates — refresh weekly.",
        "https://github.com/projectdiscovery/nuclei-templates",
        "git -C ~/.local/share/nuclei-templates pull || "
        "git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates ~/.local/share/nuclei-templates",
        300,
    ),
    (
        "frida-cleartext",
        "Frida: Cleartext HTTP",
        "frida_script",
        "Reports any http:// URL the app opens at runtime. Built-in.",
        None,
        None,
        0,
    ),
    (
        "frida-sensitive-log",
        "Frida: Sensitive Log",
        "frida_script",
        "Reports android.util.Log calls containing password/token/jwt/cookie.",
        None,
        None,
        0,
    ),
    (
        "frida-webview",
        "Frida: WebView JS Enabled",
        "frida_script",
        "Reports WebView.setJavaScriptEnabled(true) — common XSS escalation.",
        None,
        None,
        0,
    ),
    (
        "fdroid-samples",
        "F-Droid Sample APKs",
        "apk_sample",
        "Public Apache/GPL demo APKs for pipeline testing (F-Droid client, Wikipedia).",
        "https://f-droid.org/",
        "apkeep -a org.fdroid.fdroid -a org.wikipedia -d f-droid $MEDIA_ROOT/apk_samples/",
        180,
    ),
]


def upgrade() -> None:
    op.create_table(
        "marketplace_packs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=24), nullable=False),
        sa.Column(
            "state",
            sa.String(length=24),
            nullable=False,
            server_default="available",
        ),
        sa.Column("description", sa.String(length=400), nullable=False),
        sa.Column("source_url", sa.String(length=1024), nullable=True),
        sa.Column("version", sa.String(length=80), nullable=True),
        sa.Column("install_recipe", sa.Text(), nullable=True),
        sa.Column(
            "install_timeout_sec",
            sa.Integer(),
            nullable=False,
            server_default="300",
        ),
        sa.Column("refresh_cron", sa.String(length=80), nullable=True),
        sa.Column(
            "metadata_json",
            postgresql.JSON(),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("last_install_log", sa.Text(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "installed_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "last_refreshed_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column(
            "next_refresh_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.UniqueConstraint("slug", name="uq_marketplace_pack_slug"),
    )
    op.create_index(
        "ix_marketplace_packs_kind", "marketplace_packs", ["kind"]
    )
    op.create_index(
        "ix_marketplace_packs_state", "marketplace_packs", ["state"]
    )
    op.create_index(
        "ix_marketplace_packs_next_refresh_at",
        "marketplace_packs",
        ["next_refresh_at"],
    )

    # Seed the catalog
    now = datetime.now(timezone.utc)
    rows = [
        {
            "id": uuid.uuid4(),
            "slug": s[0],
            "name": s[1],
            "kind": s[2],
            "state": "available",
            "description": s[3],
            "source_url": s[4],
            "install_recipe": s[5],
            "install_timeout_sec": s[6],
            "metadata_json": {},
            "created_at": now,
            "updated_at": now,
        }
        for s in _SEED
    ]
    op.bulk_insert(
        sa.table(
            "marketplace_packs",
            sa.column("id", postgresql.UUID(as_uuid=True)),
            sa.column("slug"),
            sa.column("name"),
            sa.column("kind"),
            sa.column("state"),
            sa.column("description"),
            sa.column("source_url"),
            sa.column("install_recipe"),
            sa.column("install_timeout_sec"),
            sa.column("metadata_json", postgresql.JSON()),
            sa.column("created_at"),
            sa.column("updated_at"),
        ),
        rows,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_marketplace_packs_next_refresh_at", table_name="marketplace_packs"
    )
    op.drop_index("ix_marketplace_packs_state", table_name="marketplace_packs")
    op.drop_index("ix_marketplace_packs_kind", table_name="marketplace_packs")
    op.drop_table("marketplace_packs")
