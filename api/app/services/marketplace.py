"""Ticket 44a — MarketplaceService: list + get + lookup-by-slug.

Extended to own the ARTIFACT_PROVIDER lifecycle:
  sync_artifact_providers()  idempotent upsert for the auto-discovered
                              ARTIFACT_PROVIDERS tuple
  set_health()                write back a probe result
  list_runs_for_slug()        space-logs: last N invocations
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.models.artifact_provider_run import ArtifactProviderRun
from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackHealth,
    MarketplacePackKind,
    MarketplacePackState,
)
from shared.models.marketplace_event import MarketplacePackEvent
from shared.logging import get_logger
from shared.utils.datetime import utc_now


logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class PackRead:
    id: uuid.UUID
    slug: str
    name: str
    kind: str
    state: str
    description: str
    source_url: str | None
    version: str | None
    refresh_cron: str | None
    refresh_interval_sec: int | None
    next_refresh_at: str | None
    installed_at: str | None
    last_refreshed_at: str | None
    last_error: str | None
    health_status: str = MarketplacePackHealth.UNKNOWN.value
    health_message: str | None = None
    last_health_check_at: str | None = None
    credential_ref: uuid.UUID | None = None


@dataclass(frozen=True, slots=True)
class EventRead:
    """One audit-log row."""

    id: uuid.UUID
    pack_slug: str
    event_type: str
    from_state: str | None
    to_state: str | None
    actor: str | None
    message: str | None
    created_at: str


@dataclass(frozen=True, slots=True)
class RunRead:
    """One space-log row."""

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


def _to_read(row: MarketplacePack) -> PackRead:
    return PackRead(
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
        health_status=getattr(
            row, "health_status", MarketplacePackHealth.UNKNOWN.value
        ),
        health_message=getattr(row, "health_message", None),
        last_health_check_at=(
            row.last_health_check_at.isoformat()
            if getattr(row, "last_health_check_at", None)
            else None
        ),
        credential_ref=getattr(row, "credential_ref", None),
    )


def _run_to_read(row: ArtifactProviderRun) -> RunRead:
    return RunRead(
        id=row.id,
        scan_id=row.scan_id,
        capability_name=row.capability_name,
        binary_sha256=row.binary_sha256,
        started_at=row.started_at.isoformat(),
        duration_ms=row.duration_ms,
        findings_count=row.findings_count,
        exit_code=row.exit_code,
        error=row.error,
        log_tail=row.log_tail,
        cpu_pct_peak=getattr(row, "cpu_pct_peak", 0.0) or 0.0,
        rss_bytes_peak=getattr(row, "rss_bytes_peak", 0) or 0,
        container_name=getattr(row, "container_name", None),
    )


class PackNotFound(Exception):
    pass


class PackStateTransitionError(Exception):
    pass


class MarketplaceService:
    def __init__(self, session: AsyncSession):
        self.session = session

    def _record_event(
        self,
        *,
        pack_slug: str,
        event_type: str,
        from_state: str | None = None,
        to_state: str | None = None,
        actor: str | None = None,
        message: str | None = None,
    ) -> None:
        """Append one row to marketplace_pack_events. Caller owns the
        commit boundary — the row flushes with whatever state change
        it accompanies, so the audit log and the state stay consistent."""
        self.session.add(
            MarketplacePackEvent(
                pack_slug=pack_slug,
                event_type=event_type[:40],
                from_state=from_state,
                to_state=to_state,
                actor=(actor or "")[:120] or None,
                message=(message or "")[-4000:] or None,
            )
        )

    async def list_events_for_slug(
        self, slug: str, *, limit: int = 100
    ) -> list["EventRead"]:
        q = (
            select(MarketplacePackEvent)
            .where(MarketplacePackEvent.pack_slug == slug)
            .order_by(MarketplacePackEvent.created_at.desc())
            .limit(max(1, min(limit, 500)))
        )
        rows = (await self.session.execute(q)).scalars().all()
        return [
            EventRead(
                id=r.id,
                pack_slug=r.pack_slug,
                event_type=r.event_type,
                from_state=r.from_state,
                to_state=r.to_state,
                actor=r.actor,
                message=r.message,
                created_at=r.created_at.isoformat(),
            )
            for r in rows
        ]

    async def mark_installing(self, slug: str) -> MarketplacePack:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        if row.state in ("installing", "refreshing"):
            raise PackStateTransitionError(
                f"pack {slug} already in-flight: {row.state}"
            )
        from shared.utils.datetime import utc_now

        prior = row.state
        row.state = (
            "refreshing"
            if row.state in ("installed", "outdated")
            else "installing"
        )
        row.updated_at = utc_now()
        row.last_error = None
        self.session.add(row)
        self._record_event(
            pack_slug=slug,
            event_type="install_started",
            from_state=prior,
            to_state=row.state,
        )
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def mark_installed(self, slug: str, log_tail: str) -> None:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        prior = row.state
        now = utc_now()
        row.state = "installed"
        row.installed_at = now
        row.last_refreshed_at = now
        row.updated_at = now
        row.last_install_log = log_tail
        row.last_error = None
        self.session.add(row)
        self._record_event(
            pack_slug=slug,
            event_type="install_succeeded",
            from_state=prior,
            to_state="installed",
            message=log_tail,
        )
        await self.session.commit()

    async def mark_failed(
        self, slug: str, log_tail: str, error_tail: str | None
    ) -> None:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        prior = row.state
        row.state = "failed"
        row.updated_at = utc_now()
        row.last_install_log = log_tail
        row.last_error = (error_tail or log_tail)[-4000:]
        self.session.add(row)
        self._record_event(
            pack_slug=slug,
            event_type="install_failed",
            from_state=prior,
            to_state="failed",
            message=(error_tail or log_tail),
        )
        await self.session.commit()

    async def set_schedule(
        self, slug: str, interval_sec: int | None
    ) -> MarketplacePack:
        """Ticket 44c — set or clear the pack's refresh schedule.

        None clears the schedule; a positive int sets it + seeds
        next_refresh_at = now + interval so the next tick picks it up.
        """
        from datetime import timedelta
        from shared.utils.datetime import utc_now

        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)

        if interval_sec is None or interval_sec <= 0:
            row.refresh_interval_sec = None
            row.next_refresh_at = None
        else:
            row.refresh_interval_sec = max(60, min(interval_sec, 30 * 24 * 3600))
            row.next_refresh_at = utc_now() + timedelta(
                seconds=row.refresh_interval_sec
            )

        row.updated_at = utc_now()
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def set_disabled(self, slug: str, disabled: bool) -> MarketplacePack:
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        from shared.utils.datetime import utc_now

        prior = row.state
        if disabled:
            row.state = "disabled"
        else:
            # Re-enable: available if never installed, else installed
            row.state = "installed" if row.installed_at else "available"
        row.updated_at = utc_now()
        self.session.add(row)
        self._record_event(
            pack_slug=slug,
            event_type="disabled" if disabled else "enabled",
            from_state=prior,
            to_state=row.state,
        )
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def list_packs(
        self,
        *,
        kind: str | None = None,
        state: str | None = None,
        search: str | None = None,
        health: str | None = None,
    ) -> list[PackRead]:
        q = select(MarketplacePack)
        if kind:
            q = q.where(MarketplacePack.kind == kind)
        if state:
            q = q.where(MarketplacePack.state == state)
        if health:
            q = q.where(MarketplacePack.health_status == health)
        if search:
            needle = f"%{search.strip()}%"
            q = q.where(
                MarketplacePack.name.ilike(needle)
                | MarketplacePack.slug.ilike(needle)
                | MarketplacePack.description.ilike(needle)
            )
        q = q.order_by(MarketplacePack.kind.asc(), MarketplacePack.name.asc())
        rows = (await self.session.execute(q)).scalars().all()
        return [_to_read(r) for r in rows]

    async def get_by_slug(self, slug: str) -> MarketplacePack | None:
        row = (
            await self.session.execute(
                select(MarketplacePack).where(MarketplacePack.slug == slug)
            )
        ).scalars().first()
        return row

    async def pack_state_by_slug(self, slug: str) -> str | None:
        """Doctor's single-shot lookup — just the state string, or None
        if the catalog hasn't been seeded."""
        row = await self.get_by_slug(slug)
        return row.state if row else None

    async def create_pack_from_input(
        self,
        *,
        slug: str | None,
        name: str | None,
        kind: str | None,
        description: str | None,
        source_url: str | None,
        version: str | None,
        install_recipe: str | None,
        install_timeout_sec: int,
        refresh_interval_sec: int | None,
        credential_ref: uuid.UUID | None,
        metadata: dict,
        manifest_json: dict | None,
        manifest_url: str | None,
        discover_image: str | None,
    ) -> MarketplacePack:
        """Ticket 50-00 — create an arbitrary pack from one of three
        input shapes: inline, manifest-JSON (direct or via URL), or a
        DockerHub discover promotion.

        Validation order: at least one shape must be present; the
        resulting (slug, kind, description) triple must be complete
        after merge; slug must be unique. The row lands in state
        AVAILABLE — nothing runs or pulls until the operator calls
        POST /install.
        """
        import httpx

        from shared.models.marketplace import MARKETPLACE_PACK_KINDS

        merged: dict = {}

        if manifest_url:
            if manifest_json is not None or discover_image:
                raise ValueError(
                    "pass only one of manifest_url, manifest_json, "
                    "discover_image"
                )
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.get(manifest_url)
                    resp.raise_for_status()
                    fetched = resp.json()
            except Exception as exc:
                raise ValueError(
                    f"manifest_url fetch failed: {type(exc).__name__}: {exc}"
                ) from exc
            if not isinstance(fetched, dict):
                raise ValueError("manifest_url did not return a JSON object")
            merged.update(fetched)
        elif manifest_json is not None:
            if discover_image:
                raise ValueError(
                    "pass only one of manifest_url, manifest_json, "
                    "discover_image"
                )
            merged.update(manifest_json)
        elif discover_image:
            from shared.services.marketplace.dockerhub import (
                acquire_slot,
                search,
            )

            ok, retry_after = await acquire_slot()
            if not ok:
                raise ValueError(
                    f"dockerhub rate window full; retry in {retry_after}s"
                )
            candidates = await search(discover_image, limit=1)
            if not candidates:
                raise ValueError(
                    f"dockerhub: no candidate matches '{discover_image}'"
                )
            top = candidates[0]
            # Promote the discover result into a manifest-shaped dict.
            # suggested_capability_name is the slug stem; the full
            # install recipe comes from the suggested_manifest (which
            # dockerhub.py pre-fills with a safe "docker pull" + run
            # skeleton) or is rebuilt from the image name here.
            hint = dict(top.suggested_manifest or {})
            merged.update(
                {
                    "slug": top.suggested_capability_name or top.image.replace("/", ".").replace("_", "-"),
                    "name": top.image,
                    "kind": "docker_image",
                    "description": (top.description or top.image)[:400],
                    "source_url": f"https://hub.docker.com/r/{top.image}",
                    "install_recipe": hint.get(
                        "install_recipe", f"docker pull {top.image}"
                    ),
                    "metadata": {
                        **hint,
                        "discover_promoted_from": top.image,
                        "discover_star_count": top.star_count,
                        "discover_pull_count": top.pull_count,
                        "discover_is_official": top.is_official,
                    },
                }
            )

        # Flat caller-supplied fields win over anything in the manifest
        # merge — the caller may want to override the slug or
        # install_recipe on top of a promoted discover result.
        if slug is not None:
            merged["slug"] = slug
        if name is not None:
            merged["name"] = name
        if kind is not None:
            merged["kind"] = kind
        if description is not None:
            merged["description"] = description
        if source_url is not None:
            merged["source_url"] = source_url
        if version is not None:
            merged["version"] = version
        if install_recipe is not None:
            merged["install_recipe"] = install_recipe
        if metadata:
            merged.setdefault("metadata", {}).update(metadata)

        # Required fields check.
        required = ("slug", "name", "kind", "description")
        missing = [f for f in required if not merged.get(f)]
        if missing:
            raise ValueError(f"missing required fields: {missing}")

        if merged["kind"] not in MARKETPLACE_PACK_KINDS:
            raise ValueError(
                f"kind must be one of {list(MARKETPLACE_PACK_KINDS)}, "
                f"got {merged['kind']!r}"
            )

        # Slug uniqueness.
        existing = await self.get_by_slug(merged["slug"])
        if existing is not None:
            raise ValueError(f"slug already in use: {merged['slug']}")

        row = MarketplacePack(
            slug=merged["slug"][:80],
            name=merged["name"][:120],
            kind=merged["kind"],
            state=MarketplacePackState.AVAILABLE.value,
            description=merged["description"][:400],
            source_url=(merged.get("source_url") or None),
            version=(merged.get("version") or None),
            install_recipe=merged.get("install_recipe"),
            install_timeout_sec=max(
                30, min(int(install_timeout_sec), 7200)
            ),
            refresh_interval_sec=(
                max(60, min(int(refresh_interval_sec), 30 * 24 * 3600))
                if refresh_interval_sec
                else None
            ),
            credential_ref=credential_ref,
            metadata_json=(merged.get("metadata") or {}),
        )
        self.session.add(row)
        self._record_event(
            pack_slug=row.slug,
            event_type="created",
            from_state=None,
            to_state=MarketplacePackState.AVAILABLE.value,
            actor="create_pack",
            message=(
                "discover_promoted"
                if discover_image
                else "manifest_url"
                if manifest_url
                else "manifest_json"
                if manifest_json is not None
                else "inline"
            ),
        )
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def set_credential(
        self, slug: str, credential_ref: uuid.UUID | None
    ) -> MarketplacePack:
        """Ticket 50-02 — assign or clear the AiConnection ref for this
        pack. Validates that the referenced connection exists before
        storing; a missing connection produces a typed error instead of
        a late FK violation at install time."""
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        if credential_ref is not None:
            from shared.models.ai import AiConnection

            found = (
                await self.session.execute(
                    select(AiConnection).where(
                        AiConnection.id == credential_ref
                    )
                )
            ).scalars().first()
            if found is None:
                raise ValueError(
                    f"no AiConnection with id {credential_ref}"
                )
        prior = row.credential_ref
        row.credential_ref = credential_ref
        row.updated_at = utc_now()
        self.session.add(row)
        self._record_event(
            pack_slug=slug,
            event_type=(
                "credential_assigned"
                if credential_ref is not None
                else "credential_cleared"
            ),
            from_state=row.state,
            to_state=row.state,
            message=(
                f"ai_connection_id={credential_ref}"
                if credential_ref is not None
                else f"cleared (was {prior})"
            ),
        )
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def fleet_health_summary(self) -> dict:
        """Aggregate counts for the dashboard header.

        Returns {total, by_health:{...}, by_kind:{...}, by_state:{...},
        stale_probes} — the stale_probes count is packs whose health
        has never been probed, so the dashboard can prompt a bulk
        probe-all."""
        from shared.models.marketplace import MarketplacePackHealth

        rows = (
            await self.session.execute(select(MarketplacePack))
        ).scalars().all()
        by_health: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        by_state: dict[str, int] = {}
        stale = 0
        for r in rows:
            h = getattr(r, "health_status", MarketplacePackHealth.UNKNOWN.value)
            by_health[h] = by_health.get(h, 0) + 1
            by_kind[r.kind] = by_kind.get(r.kind, 0) + 1
            by_state[r.state] = by_state.get(r.state, 0) + 1
            if not getattr(r, "last_health_check_at", None):
                stale += 1
        return {
            "total": len(rows),
            "by_health": by_health,
            "by_kind": by_kind,
            "by_state": by_state,
            "stale_probes": stale,
        }

    async def fleet_metrics(self, *, window: int = 100) -> dict:
        """Dashboard metrics from the last `window` runs per pack.

        Surfaces: top-N by avg CPU, top-N by peak RSS, slowest avg
        duration, and highest error rate. Operators spot runaway
        scanners without opening each pack's runs page."""
        # One aggregating pass over the last `window` runs across all
        # capabilities. SQL-light: pulls rows, groups in-memory. The
        # artifact_provider_runs table is bounded by runs-per-rescan
        # so this stays cheap.
        q = (
            select(ArtifactProviderRun)
            .order_by(ArtifactProviderRun.started_at.desc())
            .limit(max(10, min(window * 50, 5000)))
        )
        rows = (await self.session.execute(q)).scalars().all()
        buckets: dict[str, dict] = {}
        for r in rows:
            b = buckets.setdefault(
                r.capability_name,
                {
                    "runs": 0,
                    "errors": 0,
                    "duration_ms_sum": 0,
                    "cpu_sum": 0.0,
                    "cpu_runs": 0,
                    "rss_peak": 0,
                    "findings_sum": 0,
                },
            )
            b["runs"] += 1
            if r.error:
                b["errors"] += 1
            b["duration_ms_sum"] += r.duration_ms or 0
            cpu = float(getattr(r, "cpu_pct_peak", 0.0) or 0.0)
            # Only count runs that actually reported CPU — hardcoded
            # Python providers always report 0, which would drag the
            # average to near-zero and hide a runaway container.
            if cpu > 0.0:
                b["cpu_sum"] += cpu
                b["cpu_runs"] += 1
            b["rss_peak"] = max(
                b["rss_peak"], int(getattr(r, "rss_bytes_peak", 0) or 0)
            )
            b["findings_sum"] += r.findings_count or 0

        summary: list[dict] = []
        for cap, b in buckets.items():
            n = max(1, b["runs"])
            cpu_n = max(1, b["cpu_runs"])
            summary.append(
                {
                    "capability_name": cap,
                    "runs": b["runs"],
                    "avg_duration_ms": b["duration_ms_sum"] // n,
                    "avg_cpu_pct_peak": (
                        round(b["cpu_sum"] / cpu_n, 2)
                        if b["cpu_runs"] > 0
                        else None
                    ),
                    "cpu_samples": b["cpu_runs"],
                    "max_rss_bytes_peak": b["rss_peak"],
                    "total_findings": b["findings_sum"],
                    "error_rate": round(b["errors"] / n, 3),
                }
            )
        summary.sort(key=lambda x: x["runs"], reverse=True)
        return {
            "window_rows": len(rows),
            "providers": summary,
        }

    async def delete_pack(
        self, slug: str, *, cascade_children: bool = True
    ) -> dict:
        """Remove a pack. Returns {deleted_runs, deleted_children}.

        Safety: only AVAILABLE, FAILED, or OUTDATED rows are deletable.
        INSTALLED packs must be disabled first so the operator
        confirms the fleet loses a scanner.

        Cascades (opt-out with cascade_children=False):
          - artifact_provider_runs rows for this capability
          - DOCKER_IMAGE children whose metadata_json.source_slug
            matches this slug (only when deleting a TEMPLATE_SOURCE)
        """
        from shared.models.artifact_provider_run import ArtifactProviderRun
        from shared.models.marketplace import MarketplacePackKind

        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        if row.state in ("installed", "installing", "refreshing"):
            raise PackStateTransitionError(
                f"pack {slug} is {row.state} — disable it first before deleting"
            )

        # Orphan audit: runs rows reference by capability_name string,
        # not FK. We delete by name match so the audit log doesn't
        # accumulate rows for a capability nothing can run anymore.
        runs_rows = (
            await self.session.execute(
                select(ArtifactProviderRun).where(
                    ArtifactProviderRun.capability_name == slug
                )
            )
        ).scalars().all()
        for rr in runs_rows:
            await self.session.delete(rr)

        self._record_event(
            pack_slug=slug,
            event_type="deleted",
            from_state=row.state,
            to_state=None,
            message=f"deleted_runs={len(runs_rows)}",
        )
        children_deleted = 0
        if (
            cascade_children
            and row.kind == MarketplacePackKind.TEMPLATE_SOURCE.value
        ):
            # Find DOCKER_IMAGE children whose source_slug points here.
            # Delete only the AVAILABLE/OUTDATED/FAILED ones — never
            # pull the rug on an INSTALLED child; those keep running.
            children = (
                await self.session.execute(
                    select(MarketplacePack).where(
                        MarketplacePack.kind
                        == MarketplacePackKind.DOCKER_IMAGE.value
                    )
                )
            ).scalars().all()
            for child in children:
                src = (child.metadata_json or {}).get("source_slug")
                if src != slug:
                    continue
                if child.state in (
                    "installed",
                    "installing",
                    "refreshing",
                ):
                    continue
                await self.session.delete(child)
                children_deleted += 1

        await self.session.delete(row)
        await self.session.commit()
        return {
            "deleted_runs": len(runs_rows),
            "deleted_children": children_deleted,
        }

    async def sync_artifact_providers(
        self, providers: Iterable[tuple[str, str, str]]
    ) -> list[PackRead]:
        """Idempotent upsert for the auto-discovered artifact-analysis
        providers. Call on worker startup once ARTIFACT_PROVIDERS is
        materialized.

        `providers` is an iterable of (capability_name, display_name,
        description). Rows absent from the DB are inserted as
        state=INSTALLED (the code is in the worker image, nothing to
        pull). Rows already present are left alone — operator-set
        state/version/etc are authoritative.
        """
        now = utc_now()
        existing_by_slug = {
            r.slug: r
            for r in (
                await self.session.execute(
                    select(MarketplacePack).where(
                        MarketplacePack.kind
                        == MarketplacePackKind.ARTIFACT_PROVIDER.value
                    )
                )
            )
            .scalars()
            .all()
        }
        upserted: list[MarketplacePack] = []
        for slug, name, description in providers:
            existing = existing_by_slug.get(slug)
            if existing is not None:
                # Refresh name + description if the provider's identity
                # evolved between releases; never touch state/health.
                dirty = False
                clamped_desc = description[:400]
                if existing.name != name:
                    existing.name = name
                    dirty = True
                if (existing.description or "") != clamped_desc:
                    existing.description = clamped_desc
                    dirty = True
                if dirty:
                    existing.updated_at = now
                    self.session.add(existing)
                continue
            row = MarketplacePack(
                slug=slug,
                name=name,
                kind=MarketplacePackKind.ARTIFACT_PROVIDER.value,
                state=MarketplacePackState.INSTALLED.value,
                description=description[:400],
                installed_at=now,
                health_status=MarketplacePackHealth.UNKNOWN.value,
            )
            self.session.add(row)
            self._record_event(
                pack_slug=slug,
                event_type="registered",
                from_state=None,
                to_state=MarketplacePackState.INSTALLED.value,
                actor="startup_sync",
                message="auto-registered from ARTIFACT_PROVIDERS",
            )
            upserted.append(row)
        await self.session.commit()
        for row in upserted:
            await self.session.refresh(row)
        return [_to_read(r) for r in upserted]

    async def sync_vuln_scanners(
        self, scanners: Iterable[tuple[str, str, str, str | None]]
    ) -> list[PackRead]:
        """Idempotent upsert for the auto-discovered VulnScanner classes.

        Mirrors sync_artifact_providers() so the vulnerability-scan fleet
        (nuclei, krait, npm_audit, ...) surfaces in /marketplace/packs
        alongside the artifact-analysis providers. One pack per scanner,
        kind=BINARY, keyed by Scanner enum value as slug.

        `scanners` is an iterable of (slug, name, description, binary):
        binary is the CLI name VulnScanner.availability() checks, or None
        for pure-python scanners (npm_audit). Rows absent from the DB are
        inserted as state=INSTALLED; rows already present are left alone
        except for name/description refresh (operator-set health stays).
        """
        now = utc_now()
        existing_by_slug = {
            r.slug: r
            for r in (
                await self.session.execute(
                    select(MarketplacePack).where(
                        MarketplacePack.kind
                        == MarketplacePackKind.BINARY.value,
                        MarketplacePack.slug.in_(
                            [slug for slug, _n, _d, _b in scanners]
                        ),
                    )
                )
            )
            .scalars()
            .all()
        }
        upserted: list[MarketplacePack] = []
        for slug, name, description, _binary in scanners:
            existing = existing_by_slug.get(slug)
            clamped_desc = description[:400]
            if existing is not None:
                dirty = False
                if existing.name != name:
                    existing.name = name
                    dirty = True
                if (existing.description or "") != clamped_desc:
                    existing.description = clamped_desc
                    dirty = True
                if dirty:
                    existing.updated_at = now
                    self.session.add(existing)
                continue
            row = MarketplacePack(
                slug=slug,
                name=name,
                kind=MarketplacePackKind.BINARY.value,
                state=MarketplacePackState.INSTALLED.value,
                description=clamped_desc,
                installed_at=now,
                health_status=MarketplacePackHealth.UNKNOWN.value,
            )
            self.session.add(row)
            self._record_event(
                pack_slug=slug,
                event_type="registered",
                from_state=None,
                to_state=MarketplacePackState.INSTALLED.value,
                actor="startup_sync",
                message="auto-registered from VulnScanner registry",
            )
            upserted.append(row)
        await self.session.commit()
        for row in upserted:
            await self.session.refresh(row)
        return [_to_read(r) for r in upserted]

    async def set_health(
        self,
        slug: str,
        status: MarketplacePackHealth,
        message: str | None,
    ) -> MarketplacePack:
        """Persist the result of a live-doctor probe."""
        row = await self.get_by_slug(slug)
        if row is None:
            raise PackNotFound(slug)
        prior_health = row.health_status
        row.health_status = status.value
        row.health_message = (message or "")[:400] or None
        row.last_health_check_at = utc_now()
        row.updated_at = utc_now()
        # Only log when the health verdict changes — a healthy pack
        # being re-probed shouldn't bloat the audit log.
        if prior_health != status.value:
            self._record_event(
                pack_slug=slug,
                event_type="health_changed",
                from_state=prior_health,
                to_state=status.value,
                message=message,
            )
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def list_runs_for_slug(
        self, slug: str, *, limit: int = 50
    ) -> list[RunRead]:
        """Space-logs view: last N invocations of this pack's provider."""
        q = (
            select(ArtifactProviderRun)
            .where(ArtifactProviderRun.capability_name == slug)
            .order_by(ArtifactProviderRun.started_at.desc())
            .limit(max(1, min(limit, 500)))
        )
        rows = (await self.session.execute(q)).scalars().all()
        return [_run_to_read(r) for r in rows]

    async def record_run(
        self,
        *,
        capability_name: str,
        binary_sha256: str,
        started_at: datetime,
        duration_ms: int,
        findings_count: int,
        scan_id: uuid.UUID | None = None,
        exit_code: int | None = None,
        error: str | None = None,
        log_tail: str | None = None,
        cpu_pct_peak: float = 0.0,
        rss_bytes_peak: int = 0,
        container_name: str | None = None,
    ) -> ArtifactProviderRun:
        """Insert one space-log row. Caller owns the commit boundary —
        the dispatcher batches these to avoid one commit per provider."""
        row = ArtifactProviderRun(
            scan_id=scan_id,
            capability_name=capability_name,
            binary_sha256=binary_sha256,
            started_at=started_at,
            duration_ms=max(0, duration_ms),
            findings_count=max(0, findings_count),
            exit_code=exit_code,
            error=(error or "")[:400] or None,
            log_tail=(log_tail or "")[-400:] or None,
            cpu_pct_peak=max(0.0, float(cpu_pct_peak)),
            rss_bytes_peak=max(0, int(rss_bytes_peak)),
            container_name=(container_name or "")[:120] or None,
        )
        self.session.add(row)
        return row
