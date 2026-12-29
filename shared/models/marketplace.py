"""Ticket 44a — Marketplace packs.

A pack catalog an operator browses and installs in one click. The
intake doctor reads install state from here instead of running
docker/which probes every intake.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import Index, UniqueConstraint
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, text_column
from shared.utils.datetime import utc_now


class MarketplacePackKind(StrEnum):
    DOCKER_IMAGE = "docker_image"
    BINARY = "binary"
    FRIDA_SCRIPT = "frida_script"
    WORDLIST = "wordlist"
    TEMPLATE = "template"
    APK_SAMPLE = "apk_sample"
    # A row of this kind represents an auto-discovered scanner in the
    # ARTIFACT_PROVIDERS tuple (zword, rea, templates, fork.*). Rows
    # are upserted idempotently by MarketplaceService.sync_artifact_providers()
    # on startup; operators toggle them per ScanContext via scanner_toggles.
    ARTIFACT_PROVIDER = "artifact_provider"
    # Remote catalog of DOCKER_IMAGE manifests the operator has subscribed
    # to. Nuclei-templates analog — the row's install_recipe fetches
    # the catalog, then template_source.sync_source() upserts child
    # DOCKER_IMAGE rows. refresh_cron / refresh_interval_sec drive the
    # cadence via the existing schedule_tick worker.
    TEMPLATE_SOURCE = "template_source"
    # LLM-driven scanners (vulnhuntr, fabric, strix). Lifecycle is identical
    # to DOCKER_IMAGE — a container that wraps a prompt-shaped invocation.
    # The distinguishing property is credential_ref: the pack needs one of
    # the operator's AiConnection rows to resolve an API key at run time.
    AI_PROVIDER = "ai_provider"
    # T-105 — hunting carepackage: a meta-pack that bundles everything
    # needed for a specific hunting workflow into one install. Common
    # shape: a redroid emulator image + Frida gadgets + Frida scripts +
    # an android_profile manifest the mobile + APK runtime stages pick
    # up. Lifecycle is the existing recipe path (bash -c
    # <install_recipe>); the recipe typically pulls a docker image,
    # drops files under $MEDIA_ROOT/carepackages/<slug>/, and writes a
    # manifest.json the android + mobile_apps stages can discover.
    #
    # metadata_json shape:
    #   {
    #     "redroid_image": "redroid/redroid:13.0.0_64only-latest",
    #     "frida_gadget_url": "https://.../frida-gadget-...-android-arm64.so.xz",
    #     "frida_scripts": ["pin-bypass.js", "root-detection-bypass.js"],
    #     "android_profile": "default",
    #     "manifest_path": "manifest.json"
    #   }
    CAREPACKAGE = "carepackage"


class MarketplaceProviderType(StrEnum):
    """Two provider-type contracts the marketplace dispatches against.

    `blob`: per-artifact static analyzer — Vulnhuntr, Fabric, any future
    `stages/artifact_analysis/providers/*_runner.py`. One input blob
    (binary, source archive, etc.), zero or more findings emitted.

    `run`: campaign-level autonomous run — Strix. Takes targets +
    scope + budget, launches its own container for minutes-to-hours,
    emits a run record + findings + cost + audit log. Dispatched by
    `stages/campaign_analysis/`, NOT `stages/artifact_analysis/`.

    Existing non-AI packs (DOCKER_IMAGE, BINARY, TEMPLATE_SOURCE, ...)
    default to `blob`; the column is nullable only for migration
    simplicity and backfilled by the Phase 1 alembic revision.
    """

    BLOB = "blob"
    RUN = "run"


MARKETPLACE_PROVIDER_TYPES: tuple[str, ...] = tuple(
    t.value for t in MarketplaceProviderType
)


class MarketplacePackState(StrEnum):
    AVAILABLE = "available"
    INSTALLING = "installing"
    INSTALLED = "installed"
    OUTDATED = "outdated"
    REFRESHING = "refreshing"
    FAILED = "failed"
    DISABLED = "disabled"


class MarketplacePackHealth(StrEnum):
    """Live-doctor status for an installed pack. Separate from `state`
    (lifecycle) because a pack can be INSTALLED but the tool it wraps
    may be missing from $PATH on the current worker."""

    UNKNOWN = "unknown"      # never probed
    HEALTHY = "healthy"      # last probe succeeded
    DEGRADED = "degraded"    # probe succeeded with warnings (version mismatch, …)
    UNHEALTHY = "unhealthy"  # probe failed — tool missing / crashed


MARKETPLACE_PACK_KINDS: tuple[str, ...] = tuple(
    k.value for k in MarketplacePackKind
)
MARKETPLACE_PACK_STATES: tuple[str, ...] = tuple(
    s.value for s in MarketplacePackState
)
MARKETPLACE_PACK_HEALTHS: tuple[str, ...] = tuple(
    h.value for h in MarketplacePackHealth
)


class MarketplacePack(SQLModel, table=True):
    __tablename__ = "marketplace_packs"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_marketplace_pack_slug"),
        Index("ix_marketplace_packs_kind", "kind"),
        Index("ix_marketplace_packs_state", "state"),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    slug: str = SQLField(max_length=80)
    name: str = SQLField(max_length=120)
    kind: str = SQLField(max_length=24)
    state: str = SQLField(
        default=MarketplacePackState.AVAILABLE.value, max_length=24
    )
    description: str = SQLField(max_length=400)
    source_url: str | None = SQLField(default=None, max_length=1024)
    version: str | None = SQLField(default=None, max_length=80)
    install_recipe: str | None = text_column()
    install_timeout_sec: int = SQLField(default=300)
    refresh_cron: str | None = SQLField(default=None, max_length=80)
    refresh_interval_sec: int | None = SQLField(default=None)
    metadata_json: dict = json_dict()
    last_install_log: str | None = text_column()
    last_error: str | None = text_column()
    created_at: datetime = SQLField(default_factory=utc_now)
    updated_at: datetime = SQLField(default_factory=utc_now)
    installed_at: datetime | None = SQLField(default=None)
    last_refreshed_at: datetime | None = SQLField(default=None)
    next_refresh_at: datetime | None = SQLField(default=None, index=True)
    # Live-doctor fields. Separate from `state` (lifecycle). UNKNOWN
    # until health_check runs. `health_message` is a short one-line
    # explanation suitable for the UI pill — never raw stderr.
    health_status: str = SQLField(
        default=MarketplacePackHealth.UNKNOWN.value, max_length=24
    )
    health_message: str | None = SQLField(default=None, max_length=400)
    last_health_check_at: datetime | None = SQLField(default=None)
    # Ticket 50-02 — AI providers resolve their API key through an existing
    # AiConnection row (operator's saved OpenAI/Anthropic/LM Studio key).
    # Nullable because non-AI packs don't need it. Foreign key wired via
    # the alembic migration, not an ORM relationship — marketplace.py must
    # not import from AI modules (keeps the dependency tree a DAG).
    credential_ref: uuid.UUID | None = SQLField(default=None, index=True)
    # Phase 1 Strix integration — distinguishes `blob` (per-artifact
    # provider dispatched by stages/artifact_analysis/) from `run`
    # (campaign-level autonomous provider dispatched by
    # stages/campaign_analysis/). All pre-existing rows backfill to
    # `blob` in the migration; column is nullable only to let the
    # backfill run without touching every row twice.
    provider_type: str | None = SQLField(
        default=MarketplaceProviderType.BLOB.value, max_length=16
    )
    # Pack-manifest schema version, bumped when the manifest shape
    # changes in a non-additive way. 1 = original blob-only manifest;
    # 2 = adds provider_type + run-provider manifest keys.
    schema_version: int = SQLField(default=1)
