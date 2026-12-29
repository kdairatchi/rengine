"""Ticket 44a — /marketplace API."""

from __future__ import annotations

import dataclasses
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.database import get_session
from app.services.marketplace import MarketplaceService


router = APIRouter(prefix="/marketplace", tags=["marketplace"])


def get_marketplace_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> MarketplaceService:
    return MarketplaceService(session)


class PackOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    kind: str
    state: str
    description: str
    source_url: str | None
    version: str | None
    refresh_cron: str | None
    refresh_interval_sec: int | None = None
    next_refresh_at: str | None = None
    installed_at: str | None
    last_refreshed_at: str | None
    last_error: str | None
    credential_ref: uuid.UUID | None = None
    # L2 (this session) — health probe output is already computed in
    # app/services/marketplace.py from each pack's `doctor_*` service
    # (carepackage/docker/ai_provider). The TS Pack interface already
    # expects these; we were just not emitting them. Exposing them so
    # the marketplace page can render a health dot per card.
    health_status: str | None = None
    health_message: str | None = None
    last_health_check_at: str | None = None


class PackDetailOut(PackOut):
    install_recipe: str | None
    install_timeout_sec: int
    last_install_log: str | None
    metadata: dict


def _pack_out(row) -> PackOut:
    """Ticket 44c: shared PackOut constructor that carries the new
    schedule fields. One source of truth across install/disable/schedule
    endpoint responses."""
    return PackOut(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        refresh_interval_sec=getattr(row, "refresh_interval_sec", None),
        next_refresh_at=(
            row.next_refresh_at.isoformat() if row.next_refresh_at else None
        ),
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
        credential_ref=getattr(row, "credential_ref", None),
        health_status=getattr(row, "health_status", None),
        health_message=getattr(row, "health_message", None),
        last_health_check_at=(
            row.last_health_check_at.isoformat()
            if getattr(row, "last_health_check_at", None)
            else None
        ),
    )


@router.get("/packs", response_model=list[PackOut])
async def list_packs(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    kind: str | None = Query(default=None, max_length=24),
    state: str | None = Query(default=None, max_length=24),
    health: str | None = Query(default=None, max_length=24),
    search: str | None = Query(default=None, max_length=120),
):
    """List packs, filterable by kind + state + health + fuzzy search
    on name/slug/description."""
    packs = await svc.list_packs(
        kind=kind, state=state, health=health, search=search
    )
    return [dataclasses.asdict(p) for p in packs]


@router.get("/packs/{slug}", response_model=PackDetailOut)
async def get_pack(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return PackDetailOut(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        installed_at=row.installed_at.isoformat() if row.installed_at else None,
        last_refreshed_at=(
            row.last_refreshed_at.isoformat() if row.last_refreshed_at else None
        ),
        last_error=row.last_error,
        install_recipe=row.install_recipe,
        install_timeout_sec=row.install_timeout_sec,
        last_install_log=row.last_install_log,
        metadata=row.metadata_json or {},
    )


# ---------- ticket 44b: install + disable ----------

from shared.services.celery_dispatch import dispatch_pack_install  # noqa: E402
from app.services.marketplace import (  # noqa: E402
    PackNotFound,
    PackStateTransitionError,
)


# ---------- ticket 50-00: create pack from arbitrary source ----------


class CreatePackIn(BaseModel):
    """Create a new marketplace pack. Three shapes share this input:

    1. inline:   caller supplies slug/name/kind/install_recipe directly.
    2. manifest: caller supplies manifest_url — API fetches JSON from it
                 and populates the row.
    3. promote:  caller supplies discover_image — API looks up the image
                 via dockerhub.search, builds a manifest hint from the
                 result, stores the row as AVAILABLE.
    """

    slug: str | None = None
    name: str | None = None
    kind: str | None = None
    description: str | None = None
    source_url: str | None = None
    version: str | None = None
    install_recipe: str | None = None
    install_timeout_sec: int = 300
    refresh_interval_sec: int | None = None
    credential_ref: uuid.UUID | None = None
    manifest_json: dict | None = None
    manifest_url: str | None = None
    discover_image: str | None = None
    metadata: dict = {}


@router.post(
    "/packs",
    response_model=PackDetailOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_pack(
    _current_user: CurrentUser,
    body: CreatePackIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Add an arbitrary pack. Operator workflows:

    - "I have a DockerHub image I want to install" → set discover_image,
      API looks it up and fills the manifest hint.
    - "I have a JSON manifest at URL X" → set manifest_url; API fetches
      and validates.
    - "I've composed the full manifest inline" → set manifest_json or
      the flat fields directly.

    Resulting row lands in state AVAILABLE. Call POST /install to pull.
    """
    try:
        row = await svc.create_pack_from_input(
            slug=body.slug,
            name=body.name,
            kind=body.kind,
            description=body.description,
            source_url=body.source_url,
            version=body.version,
            install_recipe=body.install_recipe,
            install_timeout_sec=body.install_timeout_sec,
            refresh_interval_sec=body.refresh_interval_sec,
            credential_ref=body.credential_ref,
            metadata=body.metadata,
            manifest_json=body.manifest_json,
            manifest_url=body.manifest_url,
            discover_image=body.discover_image,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )
    return PackDetailOut(
        id=row.id,
        slug=row.slug,
        name=row.name,
        kind=row.kind,
        state=row.state,
        description=row.description,
        source_url=row.source_url,
        version=row.version,
        refresh_cron=row.refresh_cron,
        installed_at=(
            row.installed_at.isoformat() if row.installed_at else None
        ),
        last_refreshed_at=(
            row.last_refreshed_at.isoformat()
            if row.last_refreshed_at
            else None
        ),
        last_error=row.last_error,
        install_recipe=row.install_recipe,
        install_timeout_sec=row.install_timeout_sec,
        last_install_log=row.last_install_log,
        metadata=row.metadata_json or {},
    )


class CredentialIn(BaseModel):
    credential_ref: uuid.UUID | None


@router.put("/packs/{slug}/credential", response_model=PackOut)
async def set_credential(
    _current_user: CurrentUser,
    slug: str,
    body: CredentialIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Assign (or clear) the AiConnection row this pack resolves at
    run time. Only AI_PROVIDER packs use this; setting it on other
    kinds is accepted but inert (so the UI can treat the field as a
    universal editor without special-casing the kind)."""
    try:
        row = await svc.set_credential(slug, body.credential_ref)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )
    return _pack_out(row)


class InstallOut(BaseModel):
    slug: str
    state: str
    detail: str


@router.post(
    "/packs/{slug}/install",
    response_model=InstallOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def install_pack(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Queue an install of this pack.

    Transitions state to installing (or refreshing when already
    installed). Celery worker runs the pack's install_recipe under a
    hard timeout. Poll GET /packs/{slug} for status transitions.
    """
    try:
        row = await svc.mark_installing(slug)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    except PackStateTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        )

    dispatch_pack_install(slug)
    return InstallOut(
        slug=row.slug,
        state=row.state,
        detail="queued; poll GET /packs/{slug} for status",
    )


class ScheduleIn(BaseModel):
    """Ticket 44c — refresh cadence. interval_sec=None clears the
    schedule; a value in [60, 2592000] enables it (clamped)."""

    interval_sec: int | None = None


@router.post("/packs/{slug}/schedule", response_model=PackOut)
async def schedule_pack(
    _current_user: CurrentUser,
    slug: str,
    body: ScheduleIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    try:
        row = await svc.set_schedule(slug, body.interval_sec)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return _pack_out(row)


class DisableIn(BaseModel):
    disabled: bool = True


@router.post("/packs/{slug}/disable", response_model=PackOut)
async def disable_pack(
    _current_user: CurrentUser,
    slug: str,
    body: DisableIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Mark pack DISABLED (operator opted out) or re-enable it.

    Disabled packs are SKIPPED by the doctor instead of warning. A
    re-enabled pack returns to `installed` when it was installed
    before, else `available`.
    """
    try:
        row = await svc.set_disabled(slug, body.disabled)
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return _pack_out(row)


# ---- Live doctor + space logs --------------------------------------

class HealthOut(BaseModel):
    slug: str
    health_status: str
    health_message: str | None
    last_health_check_at: str | None


class RunOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID | None
    capability_name: str
    binary_sha256: str
    started_at: str
    duration_ms: int
    findings_count: int
    exit_code: int | None
    error: str | None
    log_tail: str | None
    cpu_pct_peak: float = 0.0
    rss_bytes_peak: int = 0
    container_name: str | None = None


@router.post("/packs/{slug}/health", response_model=HealthOut)
async def probe_pack_health(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Run the live-doctor probe for this pack's capability and write
    the result back. For ARTIFACT_PROVIDER packs this runs
    `<tool> --version` with a bounded timeout; for other kinds it
    returns UNKNOWN and no DB write."""
    from shared.models.marketplace import (
        MarketplacePackHealth,
        MarketplacePackKind,
    )
    from stages.artifact_analysis.providers.container import (
        ContainerManifest,
        ContainerManifestError,
    )
    from shared.services.artifact_provider_health import (
        probe_ai_provider,
        probe_capability,
        probe_container_image,
    )

    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    if row.kind == MarketplacePackKind.ARTIFACT_PROVIDER.value:
        status_verdict, message = await probe_capability(slug)
    elif row.kind == MarketplacePackKind.DOCKER_IMAGE.value:
        try:
            manifest = ContainerManifest.parse(row.metadata_json or {})
        except ContainerManifestError as exc:
            status_verdict = MarketplacePackHealth.UNHEALTHY
            message = f"manifest invalid: {exc}"
        else:
            status_verdict, message = await probe_container_image(
                manifest.image
            )
    elif row.kind == MarketplacePackKind.AI_PROVIDER.value:
        meta = row.metadata_json or {}
        status_verdict, message = await probe_ai_provider(
            runner_type=meta.get("runner_type", ""),
            image=meta.get("fabric_image") or meta.get("vulnhuntr_image"),
            credential_ref=row.credential_ref,
            session=svc.session,
        )
    else:
        return HealthOut(
            slug=slug,
            health_status=MarketplacePackHealth.UNKNOWN.value,
            health_message=f"health probe not wired for kind={row.kind}",
            last_health_check_at=None,
        )
    updated = await svc.set_health(slug, status_verdict, message)
    return HealthOut(
        slug=slug,
        health_status=updated.health_status,
        health_message=updated.health_message,
        last_health_check_at=(
            updated.last_health_check_at.isoformat()
            if updated.last_health_check_at
            else None
        ),
    )


@router.get("/packs/{slug}/health", response_model=HealthOut)
async def read_pack_health(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Return the last persisted probe result. Does NOT re-run the
    probe — pair with POST /packs/{slug}/health for a fresh reading."""
    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    return HealthOut(
        slug=slug,
        health_status=getattr(row, "health_status", "unknown"),
        health_message=getattr(row, "health_message", None),
        last_health_check_at=(
            row.last_health_check_at.isoformat()
            if getattr(row, "last_health_check_at", None)
            else None
        ),
    )


class EventOut(BaseModel):
    id: uuid.UUID
    pack_slug: str
    event_type: str
    from_state: str | None
    to_state: str | None
    actor: str | None
    message: str | None
    created_at: str


@router.get("/packs/{slug}/events", response_model=list[EventOut])
async def list_pack_events(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
):
    """Audit log for this pack — lifecycle events in reverse-chronological
    order. One row per state transition, health flip, registration,
    delete, or failure."""
    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    events = await svc.list_events_for_slug(slug, limit=limit)
    return [
        EventOut(
            id=e.id,
            pack_slug=e.pack_slug,
            event_type=e.event_type,
            from_state=e.from_state,
            to_state=e.to_state,
            actor=e.actor,
            message=e.message,
            created_at=e.created_at,
        )
        for e in events
    ]


@router.get("/packs/{slug}/runs", response_model=list[RunOut])
async def list_pack_runs(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
):
    """Space logs — last N invocations of this provider. One row per
    run, including zero-finding runs (they prove the provider ran)."""
    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    runs = await svc.list_runs_for_slug(slug, limit=limit)
    return [
        RunOut(
            id=r.id,
            scan_id=r.scan_id,
            capability_name=r.capability_name,
            binary_sha256=r.binary_sha256,
            started_at=r.started_at,
            duration_ms=r.duration_ms,
            findings_count=r.findings_count,
            exit_code=r.exit_code,
            error=r.error,
            log_tail=r.log_tail,
            cpu_pct_peak=getattr(r, "cpu_pct_peak", 0.0) or 0.0,
            rss_bytes_peak=getattr(r, "rss_bytes_peak", 0) or 0,
            container_name=getattr(r, "container_name", None),
        )
        for r in runs
    ]


# ---- DockerHub discovery -------------------------------------------

class DiscoveryOut(BaseModel):
    image: str
    description: str
    star_count: int
    pull_count: int
    is_official: bool
    last_updated: str | None
    suggested_capability_name: str
    suggested_manifest: dict


@router.get("/discover", response_model=list[DiscoveryOut])
async def discover_from_dockerhub(
    _current_user: CurrentUser,
    q: Annotated[str, Query(min_length=1, max_length=120)],
    limit: Annotated[int, Query(ge=1, le=25)] = 10,
):
    """Search DockerHub for candidate scanner images. Rate-limited to
    60 calls/hour per process to stay inside DockerHub's 100/6h
    anonymous quota — a hammering client gets HTTP 429 with a
    retry-after header, never a silent IP ban."""
    from shared.services.marketplace.dockerhub import acquire_slot, search

    ok, retry_after = await acquire_slot()
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"dockerhub rate window full; retry in {retry_after}s",
            headers={"Retry-After": str(retry_after)},
        )
    found = await search(q, limit=limit)
    return [
        DiscoveryOut(
            image=c.image,
            description=c.description,
            star_count=c.star_count,
            pull_count=c.pull_count,
            is_official=c.is_official,
            last_updated=c.last_updated,
            suggested_capability_name=c.suggested_capability_name,
            suggested_manifest=c.suggested_manifest,
        )
        for c in found
    ]


# ---- Template-source sync ------------------------------------------

class SyncReportOut(BaseModel):
    source_slug: str
    added: list[str]
    updated: list[str]
    unchanged: list[str]
    outdated: list[str]
    skipped: list[dict]


@router.post("/sources/{slug}/sync", response_model=SyncReportOut)
async def sync_template_source(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Nuclei-style: pull latest from a TEMPLATE_SOURCE pack's cache
    directory and upsert child DOCKER_IMAGE rows. The source pack
    must have been installed first (its install_recipe places the
    catalog on disk at $CACHE_DIR/<slug>)."""
    from pathlib import Path

    from shared.definitions.retention import MEDIA_ROOT
    # Dispatcher routes by source_pack.metadata_json.source_format.
    from shared.services.marketplace.source_sync import sync_source

    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="source not found"
        )
    if row.kind != "template_source":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"pack '{slug}' is kind={row.kind}, not template_source",
        )
    cache_dir = Path(MEDIA_ROOT) / "marketplace_cache" / slug
    report = await sync_source(
        svc.session, source_pack=row, cache_dir=cache_dir
    )
    return SyncReportOut(
        source_slug=slug,
        added=list(report.added),
        updated=list(report.updated),
        unchanged=list(report.unchanged),
        outdated=list(report.outdated),
        skipped=[{"path": p, "reason": r} for p, r in report.skipped],
    )


# ---- Operator cancel on in-flight run ------------------------------

class StopOut(BaseModel):
    slug: str
    stopped: list[str]
    not_found: list[str]


class StopIn(BaseModel):
    container_names: list[str]


@router.post("/packs/{slug}/stop", response_model=StopOut)
async def stop_pack_runs(
    _current_user: CurrentUser,
    slug: str,
    body: StopIn,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Operator cancel — `docker kill` the named containers belonging
    to this pack. Container names come from the most recent /runs
    response. Attempting to stop a container that has already exited
    is safe and lands in `not_found`."""
    from shared.services.marketplace.container_metrics import stop

    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    stopped: list[str] = []
    not_found: list[str] = []
    for name in body.container_names[:50]:
        if not isinstance(name, str) or not name:
            continue
        if not name.startswith("rengine-scan--"):
            # Defense: only kill containers we named. Operator cannot
            # accidentally stop a Postgres or Redis container.
            not_found.append(name)
            continue
        ok = await stop(name)
        (stopped if ok else not_found).append(name)
    return StopOut(slug=slug, stopped=stopped, not_found=not_found)


@router.post("/packs/{slug}/stop-all", response_model=StopOut)
async def stop_all_pack_runs(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Nuke every in-flight container belonging to this pack. Queries
    the Docker daemon for live containers matching the pack's naming
    prefix and docker-kills each one. The emergency-stop button."""
    from shared.services.marketplace.container_metrics import (
        list_running_for_capability,
        stop,
    )

    row = await svc.get_by_slug(slug)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    names = await list_running_for_capability(slug)
    stopped: list[str] = []
    not_found: list[str] = []
    for name in names:
        ok = await stop(name)
        (stopped if ok else not_found).append(name)
    return StopOut(slug=slug, stopped=stopped, not_found=not_found)


# ---- Fleet dashboard endpoints -------------------------------------

class FleetHealthOut(BaseModel):
    total: int
    by_health: dict[str, int]
    by_kind: dict[str, int]
    by_state: dict[str, int]
    stale_probes: int


@router.get("/health", response_model=FleetHealthOut)
async def fleet_health(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
):
    """Dashboard header — fleet-wide health + lifecycle counts.
    `stale_probes` is how many packs never been probed; the UI can
    show a "probe all" nudge when it's non-zero."""
    data = await svc.fleet_health_summary()
    return FleetHealthOut(**data)


class ProbeAllOut(BaseModel):
    probed: int
    results: dict[str, str]  # slug -> health_status


_PROBE_ALL_CONCURRENCY = 8


@router.post("/health/probe-all", response_model=ProbeAllOut)
async def probe_all_packs(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    kind: Annotated[str | None, Query()] = None,
):
    """Probe every pack concurrently, capped at `_PROBE_ALL_CONCURRENCY`
    in-flight docker-inspects so a 200-pack fleet doesn't flood the
    docker daemon."""
    import asyncio as _asyncio

    from sqlmodel import select as _select

    from shared.models.marketplace import (
        MarketplacePack as _MP,
        MarketplacePackHealth,
        MarketplacePackKind,
    )
    from stages.artifact_analysis.providers.container import (
        ContainerManifest,
        ContainerManifestError,
    )
    from shared.services.artifact_provider_health import (
        probe_capability,
        probe_container_image,
    )

    q = _select(_MP)
    if kind:
        q = q.where(_MP.kind == kind)
    rows = (await svc.session.execute(q)).scalars().all()

    sem = _asyncio.Semaphore(_PROBE_ALL_CONCURRENCY)

    async def _probe_one(slug: str, pack_kind: str, meta: dict | None):
        async with sem:
            if pack_kind == MarketplacePackKind.ARTIFACT_PROVIDER.value:
                return slug, await probe_capability(slug)
            if pack_kind == MarketplacePackKind.DOCKER_IMAGE.value:
                try:
                    m = ContainerManifest.parse(meta or {})
                except ContainerManifestError as exc:
                    return slug, (
                        MarketplacePackHealth.UNHEALTHY,
                        f"manifest invalid: {exc}",
                    )
                return slug, await probe_container_image(m.image)
            return slug, (
                MarketplacePackHealth.UNKNOWN,
                f"kind={pack_kind}",
            )

    coros = [_probe_one(r.slug, r.kind, r.metadata_json) for r in rows]
    outcomes = await _asyncio.gather(*coros, return_exceptions=True)
    results: dict[str, str] = {}
    probed = 0
    for outcome in outcomes:
        if isinstance(outcome, BaseException):
            continue
        slug, (verdict, message) = outcome
        try:
            await svc.set_health(slug, verdict, message)
            probed += 1
            results[slug] = verdict.value
        except Exception:  # noqa: BLE001
            continue
    return ProbeAllOut(probed=probed, results=results)


class FleetMetricsOut(BaseModel):
    window_rows: int
    providers: list[dict]


@router.get("/metrics", response_model=FleetMetricsOut)
async def fleet_metrics(
    _current_user: CurrentUser,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    window: Annotated[int, Query(ge=10, le=1000)] = 100,
):
    """Per-provider aggregate from recent runs. Each row: run count,
    avg duration, avg peak CPU, max peak RSS, total findings,
    error rate. Rank runaway scanners at a glance."""
    data = await svc.fleet_metrics(window=window)
    return FleetMetricsOut(**data)


class KindsOut(BaseModel):
    kinds: list[str]
    states: list[str]
    healths: list[str]


@router.get("/kinds", response_model=KindsOut)
async def list_kinds(_current_user: CurrentUser):
    """Enum values for UI dropdowns. One source of truth for the
    frontend's filter menus."""
    from shared.models.marketplace import (
        MARKETPLACE_PACK_HEALTHS,
        MARKETPLACE_PACK_KINDS,
        MARKETPLACE_PACK_STATES,
    )

    return KindsOut(
        kinds=list(MARKETPLACE_PACK_KINDS),
        states=list(MARKETPLACE_PACK_STATES),
        healths=list(MARKETPLACE_PACK_HEALTHS),
    )


# ---- Pack deletion (operator-confirmed) ----------------------------

class DeleteOut(BaseModel):
    slug: str
    deleted_runs: int
    deleted_children: int


@router.delete("/packs/{slug}", response_model=DeleteOut)
async def delete_pack(
    _current_user: CurrentUser,
    slug: str,
    svc: Annotated[MarketplaceService, Depends(get_marketplace_service)],
    cascade_children: Annotated[bool, Query()] = True,
):
    """Remove a pack and its audit trail. Only AVAILABLE, FAILED, or
    OUTDATED packs can be deleted — INSTALLED packs must be disabled
    first. For TEMPLATE_SOURCE packs, uninstalled DOCKER_IMAGE children
    are removed too (opt-out via cascade_children=false)."""
    from app.services.marketplace import PackStateTransitionError

    try:
        result = await svc.delete_pack(
            slug, cascade_children=cascade_children
        )
    except PackNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="pack not found"
        )
    except PackStateTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        )
    return DeleteOut(
        slug=slug,
        deleted_runs=result["deleted_runs"],
        deleted_children=result["deleted_children"],
    )


# ---- DockerHub tag lookup ------------------------------------------

@router.get("/discover/tags")
async def discover_latest_tag(
    _current_user: CurrentUser,
    image: Annotated[str, Query(min_length=3, max_length=256)],
):
    """Look up the most recent non-latest tag for a DockerHub image.
    Shares the search endpoint's 60/hour quota so bulk tag lookups
    can't exhaust DockerHub's anonymous allowance either."""
    from shared.services.marketplace.dockerhub import acquire_slot, latest_tag

    ok, retry_after = await acquire_slot()
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"dockerhub rate window full; retry in {retry_after}s",
            headers={"Retry-After": str(retry_after)},
        )
    tag = await latest_tag(image)
    return {"image": image, "latest_tag": tag}
