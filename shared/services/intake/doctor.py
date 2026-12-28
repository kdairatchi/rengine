"""Ticket 43 — intake doctor.

A registry of named health checks. Each check returns
IntakeCheckResult(name, status, detail) within its own 3-second
budget. The whole doctor has a 10-second wall-clock budget — any
check that would exceed is marked SKIPPED.

Checks register themselves via @register_check decorator. Registry
is a module-global dict for simplicity (reNgine doesn't need a
plugin framework here — checks are added in-tree).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Awaitable, Callable

from shared.logging import get_logger


logger = get_logger(__name__)


class IntakeCheckStatus(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    SKIPPED = "skipped"


@dataclass(frozen=True, slots=True)
class IntakeCheckResult:
    name: str
    status: str
    detail: str = ""
    elapsed_ms: int = 0


@dataclass(frozen=True, slots=True)
class IntakeDoctorSummary:
    ok: int
    warn: int
    fail: int
    skipped: int
    worst: str | None  # "warn" | "fail" | None
    items: list[IntakeCheckResult] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "warn": self.warn,
            "fail": self.fail,
            "skipped": self.skipped,
            "worst": self.worst,
            "items": [
                {
                    "name": r.name,
                    "status": r.status,
                    "detail": r.detail,
                    "elapsed_ms": r.elapsed_ms,
                }
                for r in self.items
            ],
        }


CheckFunc = Callable[[dict], Awaitable[IntakeCheckResult]]

_REGISTRY: dict[str, tuple[CheckFunc, frozenset[str]]] = {}


def register_check(
    name: str, triggers: frozenset[str] | None = None
) -> Callable[[CheckFunc], CheckFunc]:
    """Register a check. `triggers` is a set of intake types this
    check should run for (e.g. {'target', 'binary.apk', 'binary.url'}).
    Pass None/empty for "runs on every ingest"."""

    def deco(fn: CheckFunc) -> CheckFunc:
        _REGISTRY[name] = (fn, frozenset(triggers or ()))
        return fn

    return deco


def _check_matches(
    triggers: frozenset[str], intake_kind: str
) -> bool:
    """A check without triggers runs every time. Otherwise the intake
    kind (e.g. 'binary.apk', 'binary.elf', 'target.url') must match
    at least one trigger prefix."""
    if not triggers:
        return True
    return any(intake_kind == t or intake_kind.startswith(t + ".") for t in triggers)


_WALL_BUDGET_SEC = 10.0
_PER_CHECK_BUDGET_SEC = 3.0


class IntakeDoctor:
    """Run the matching checks under the 10s wall budget."""

    def __init__(
        self,
        wall_budget_sec: float = _WALL_BUDGET_SEC,
        per_check_budget_sec: float = _PER_CHECK_BUDGET_SEC,
    ):
        self.wall_budget_sec = wall_budget_sec
        self.per_check_budget_sec = per_check_budget_sec

    async def run(
        self, intake_kind: str, context: dict | None = None
    ) -> IntakeDoctorSummary:
        ctx = context or {}
        deadline = time.monotonic() + self.wall_budget_sec
        items: list[IntakeCheckResult] = []

        for name, (fn, triggers) in _REGISTRY.items():
            if not _check_matches(triggers, intake_kind):
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                items.append(
                    IntakeCheckResult(
                        name=name,
                        status=IntakeCheckStatus.SKIPPED.value,
                        detail="wall-clock budget exhausted",
                    )
                )
                continue
            budget = min(remaining, self.per_check_budget_sec)
            start = time.monotonic()
            try:
                result = await asyncio.wait_for(fn(ctx), timeout=budget)
            except asyncio.TimeoutError:
                items.append(
                    IntakeCheckResult(
                        name=name,
                        status=IntakeCheckStatus.SKIPPED.value,
                        detail=f"timed out ({budget:.1f}s)",
                        elapsed_ms=int((time.monotonic() - start) * 1000),
                    )
                )
                continue
            except Exception as exc:
                items.append(
                    IntakeCheckResult(
                        name=name,
                        status=IntakeCheckStatus.FAIL.value,
                        detail=f"crashed: {exc}"[:200],
                        elapsed_ms=int((time.monotonic() - start) * 1000),
                    )
                )
                continue
            items.append(
                IntakeCheckResult(
                    name=result.name,
                    status=result.status,
                    detail=result.detail,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                )
            )

        ok = sum(1 for r in items if r.status == IntakeCheckStatus.OK.value)
        warn = sum(1 for r in items if r.status == IntakeCheckStatus.WARN.value)
        fail = sum(1 for r in items if r.status == IntakeCheckStatus.FAIL.value)
        skipped = sum(
            1 for r in items if r.status == IntakeCheckStatus.SKIPPED.value
        )
        worst = None
        if fail:
            worst = IntakeCheckStatus.FAIL.value
        elif warn:
            worst = IntakeCheckStatus.WARN.value

        return IntakeDoctorSummary(
            ok=ok, warn=warn, fail=fail, skipped=skipped, worst=worst,
            items=items,
        )


# ---------------------------------------------------------------
# Built-in checks
# ---------------------------------------------------------------


@register_check("blob_store_writable", triggers=frozenset({"binary"}))
async def _check_blob_store_writable(ctx: dict) -> IntakeCheckResult:
    """Can we write to scan_media?"""
    from shared.definitions.retention import MEDIA_ROOT

    try:
        MEDIA_ROOT.mkdir(parents=True, exist_ok=True)
        sentinel = MEDIA_ROOT / ".intake-doctor"
        sentinel.write_bytes(b"ok")
        sentinel.unlink()
    except Exception as exc:
        return IntakeCheckResult(
            name="blob_store_writable",
            status=IntakeCheckStatus.FAIL.value,
            detail=str(exc)[:200],
        )
    return IntakeCheckResult(
        name="blob_store_writable",
        status=IntakeCheckStatus.OK.value,
        detail=str(MEDIA_ROOT),
    )


@register_check("strix_binary_present", triggers=frozenset({"target.url"}))
async def _check_strix_binary(ctx: dict) -> IntakeCheckResult:
    """Ticket 44a: read Strix install state from the marketplace pack
    instead of running `which` every intake. Operator choice
    (installed / disabled / not opted-in) is now first-class state.

    Falls back to the old PATH probe only when the marketplace table
    isn't seeded yet (migration not applied) or when the session
    accessor isn't wired — keeps the check honest during bootstrap."""
    session = ctx.get("db_session")
    if session is not None:
        try:
            from app.services.marketplace import MarketplaceService

            state = await MarketplaceService(session).pack_state_by_slug("strix")
            if state == "installed":
                return IntakeCheckResult(
                    name="strix_binary_present",
                    status=IntakeCheckStatus.OK.value,
                    detail="marketplace: strix installed",
                )
            if state == "disabled":
                return IntakeCheckResult(
                    name="strix_binary_present",
                    status=IntakeCheckStatus.SKIPPED.value,
                    detail="marketplace: strix pack disabled by operator",
                )
            if state is not None:
                return IntakeCheckResult(
                    name="strix_binary_present",
                    status=IntakeCheckStatus.WARN.value,
                    detail=(
                        f"marketplace: strix pack state={state}; "
                        "install via /marketplace to enable URL-target scans"
                    ),
                )
            # state is None = catalog not seeded yet; fall through to probe
        except Exception as exc:
            # Marketplace query failed — fall through to probe, but note it
            logger.info("marketplace lookup failed; falling through: %s", exc)

    import shutil

    if shutil.which("strix") is None:
        return IntakeCheckResult(
            name="strix_binary_present",
            status=IntakeCheckStatus.WARN.value,
            detail="strix not installed; URL targets won't have AI pentest coverage",
        )
    return IntakeCheckResult(
        name="strix_binary_present",
        status=IntakeCheckStatus.OK.value,
    )


@register_check("redroid_image_present", triggers=frozenset({"binary.apk"}))
async def _check_redroid(ctx: dict) -> IntakeCheckResult:
    """Is the redroid image available? Warn when not — APK ingest
    still works, but Android dynamic-analysis runs will fail with
    EX_CONFIG until an operator pulls the image and sets
    REDROID_ENABLED=1 on the worker. There is no stub runtime."""
    import asyncio as _asyncio

    try:
        proc = await _asyncio.create_subprocess_exec(
            "docker",
            "image",
            "inspect",
            "redroid/redroid:11.0.0_64only-latest",
            stdout=_asyncio.subprocess.DEVNULL,
            stderr=_asyncio.subprocess.DEVNULL,
        )
        await _asyncio.wait_for(proc.wait(), timeout=2.0)
    except (FileNotFoundError, _asyncio.TimeoutError):
        return IntakeCheckResult(
            name="redroid_image_present",
            status=IntakeCheckStatus.WARN.value,
            detail="docker unavailable or redroid image not pulled",
        )
    if proc.returncode != 0:
        return IntakeCheckResult(
            name="redroid_image_present",
            status=IntakeCheckStatus.WARN.value,
            detail="redroid image not pulled; APK runs will use the stub runtime",
        )
    return IntakeCheckResult(
        name="redroid_image_present",
        status=IntakeCheckStatus.OK.value,
    )


# ---------- binary scanner tooling (rea + zword) ----------
# Fires on every native binary kind. The providers each degrade
# gracefully (log + return []) when their CLI is missing, so a WARN
# here never blocks ingest — it just surfaces the gap on the Doctor
# card and the Binary detail page, which is the whole point.


async def _probe_cli(name: str) -> tuple[bool, str | None]:
    """Shell-free presence probe: shutil.which + a `--version` touch.

    Returns (present, version_or_none). A CLI that `which` finds but
    that errors on `--version` still reports present with version=None,
    so the doctor doesn't call a working tool missing.
    """
    import asyncio as _asyncio
    import shutil

    if shutil.which(name) is None:
        return False, None
    try:
        proc = await _asyncio.create_subprocess_exec(
            name,
            "--version",
            stdout=_asyncio.subprocess.PIPE,
            stderr=_asyncio.subprocess.PIPE,
        )
        stdout, _ = await _asyncio.wait_for(proc.communicate(), timeout=3.0)
    except (FileNotFoundError, _asyncio.TimeoutError, OSError):
        return True, None
    text = stdout.decode(errors="replace").strip().splitlines()
    return True, (text[0] if text else None)


@register_check(
    "rea_cli_present",
    triggers=frozenset(
        {"binary.elf", "binary.pe", "binary.macho", "binary.apk", "binary"}
    ),
)
async def _check_rea(ctx: dict) -> IntakeCheckResult:
    """`rea audit-release-exposure` ships with the worker image.
    WARN when missing — the ingest baseline still fires, but the
    release-exposure findings never land until the operator reinstalls
    `rea-agents`."""
    present, version = await _probe_cli("rea")
    if not present:
        return IntakeCheckResult(
            name="rea_cli_present",
            status=IntakeCheckStatus.WARN.value,
            detail="rea not on PATH; `npm install -g rea-agents` on the worker",
        )
    return IntakeCheckResult(
        name="rea_cli_present",
        status=IntakeCheckStatus.OK.value,
        detail=f"rea {version}" if version else "rea present",
    )


@register_check(
    "zword_cli_present",
    triggers=frozenset(
        {"binary.elf", "binary.pe", "binary.macho", "binary.apk", "binary"}
    ),
)
async def _check_zword(ctx: dict) -> IntakeCheckResult:
    """`zword` is the native/CIL/Dex analyzer used by the strings-hygiene
    provider (and by future sweep providers). WARN when missing — ingest
    still succeeds, the zword providers simply skip."""
    present, version = await _probe_cli("zword")
    if not present:
        return IntakeCheckResult(
            name="zword_cli_present",
            status=IntakeCheckStatus.WARN.value,
            detail=(
                "zword not on PATH; install per worker/Dockerfile — "
                "ZwordStringsHygieneProvider and future zword providers "
                "will skip until it's back"
            ),
        )
    return IntakeCheckResult(
        name="zword_cli_present",
        status=IntakeCheckStatus.OK.value,
        detail=f"zword {version}" if version else "zword present",
    )
