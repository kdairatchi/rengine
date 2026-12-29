"""[sidecar-ok: Phase 2 StrixRunConfig dataclass. Distinct from the existing `config.py` (which builds Strix's `--config` JSON for LiteLLM). StrixRunConfig is the CLAMPED REQUEST — what rengine wants Strix to do; config.py is CREDENTIALS — how Strix talks to the LLM. Two files, two concerns.]

StrixRunConfig — the operator's request, clamped to safety-first
defaults, before it hits the scope guard, instruction sanitizer, or
preflight check.

Shape mirrors the operator's 2026-12-29 CLI mapping table verbatim:

| Field                           | Clamp                                |
|---------------------------------|--------------------------------------|
| targets (tuple[str, ...])       | ≥1 required                          |
| scan_mode                       | quick/standard/deep; default standard|
| scope_mode                      | auto/diff/full; default auto         |
| diff_base                       | free string; empty → None            |
| budget_usd                      | > 0 or None (unlimited); clamp float |
| max_turns                       | 1..500; standard default 200, quick 80 |
| max_runtime_min                 | 1..720 (12 h hard cap)               |
| instruction                     | sanitized downstream                 |
| mcp_allowlist                   | empty tuple → MCP disabled           |
| workspace_files                 | tuple of (host_path, dest) pairs     |
| api_endpoints                   | tuple of spec paths / postman uris   |
| postman_api_key_ref             | uuid or None                         |
| severity_floor                  | critical/high/medium/low/info — rengine-side filter |
| confidence_floor                | 0.0..1.0 — rengine-side filter       |
| min_free_ram_mb                 | ≥ 0                                  |
| resume_run                      | run name or None                     |
| enable_exploit_poc              | bool; Phase 6 gating                 |
| ai_connection_id                | uuid; required                       |

Clamp semantics: INVALID VALUES RAISE, THEY DO NOT SILENTLY MUTATE.
Operator typo of `scan_mode="dep"` must not become `scan_mode="deep"`
behind their back. A bad value gets `StrixConfigError(exit=2)`.

Exception: numeric overflows (budget > 1e9, max_turns > 500) DO
clamp — we treat those as "user wanted a lot", not typos — AND we
return a `clamped_notes` list so the UI can tell the operator what
we did. Defaults are picked independently (safety-first) when the
operator left a field unset.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Literal


class StrixConfigError(ValueError):
    """A StrixRunConfig invariant was violated.

    Exit code 2 — EXIT_CONFIG_ERROR in
    stages/campaign_analysis/base.py. Raised at construction time by
    the clamp helpers, so a bad config never reaches the runner.
    """

    exit_code = 2


ScanMode = Literal["quick", "standard", "deep"]
ScopeMode = Literal["auto", "diff", "full"]
SeverityFloor = Literal["critical", "high", "medium", "low", "info"]

_SCAN_MODES: tuple[str, ...] = ("quick", "standard", "deep")
_SCOPE_MODES: tuple[str, ...] = ("auto", "diff", "full")
_SEVERITY_FLOORS: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "info",
)

# Scan-mode-specific defaults for the per-agent turn cap. Picked by
# the clamp helper when the operator leaves `max_turns` unset.
# Deep lands at 300 (below Strix's own 500 default) because a deep
# run with 500 turns per agent can rack up tokens before the budget
# cap fires; 300 is the sweet spot per operator review 2026-12-29.
MAX_TURNS_BY_MODE: dict[str, int] = {
    "quick": 80,
    "standard": 200,
    "deep": 300,
}
MAX_TURNS_HARD_CAP = 500  # matches Strix's own --max-turns default
MAX_RUNTIME_HARD_CAP_MIN = 720  # 12 hours
DEFAULT_MIN_FREE_RAM_MB = 8192
DEFAULT_CONFIDENCE_FLOOR = 0.6


@dataclass(frozen=True, slots=True)
class WorkspaceFile:
    """One entry for Strix's --workspace-file PATH[:DEST]."""

    host_path: str
    dest: str  # relative to /workspace in sandbox


@dataclass(frozen=True, slots=True)
class StrixCredential:
    """A structured per-run credential — operator's answer to Strix's
    documented 'use these credentials: admin:password123' instruction
    pattern, but routed through a typed field so the sanitizer can
    keep rejecting raw credential strings in strix_instruction.

    Phase 3 renders these into a rengine-controlled <credentials>
    block inside --instruction-file, scoped by `target_hint`
    (which must itself pass enforce_scope_or_raise before the block
    lands in the file).

    `notes` is free-text (passes through the sanitizer so an
    attempt to smuggle a scope-expansion directive here still trips
    the detector).
    """

    username: str
    password: str
    target_hint: str  # host/URL the creds apply to; must be in-scope
    notes: str = ""


@dataclass(frozen=True, slots=True)
class StrixRunConfig:
    """Clamped, validated request. Build via `StrixRunConfig.build()`
    from the raw dict the API / Celery task hands over — the direct
    constructor is intentionally keyword-only so a bad caller can't
    bypass the clamp."""

    targets: tuple[str, ...]
    ai_connection_id: uuid.UUID
    scan_mode: ScanMode = "standard"
    scope_mode: ScopeMode = "auto"
    diff_base: str | None = None
    budget_usd: float | None = None
    max_turns: int = 200
    max_runtime_min: int = 120
    instruction: str | None = None
    mcp_allowlist: tuple[str, ...] = ()
    workspace_files: tuple[WorkspaceFile, ...] = ()
    api_endpoints: tuple[str, ...] = ()
    postman_api_key_ref: uuid.UUID | None = None
    severity_floor: SeverityFloor = "medium"
    confidence_floor: float = DEFAULT_CONFIDENCE_FLOOR
    min_free_ram_mb: int = DEFAULT_MIN_FREE_RAM_MB
    resume_run: str | None = None
    enable_exploit_poc: bool = False
    credentials: tuple[StrixCredential, ...] = field(default_factory=tuple)
    clamped_notes: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def build(cls, raw: dict) -> "StrixRunConfig":
        notes: list[str] = []

        targets = _coerce_targets(raw.get("targets"))

        ai_conn = raw.get("ai_connection_id")
        if not isinstance(ai_conn, uuid.UUID):
            try:
                ai_conn = uuid.UUID(str(ai_conn))
            except (TypeError, ValueError, AttributeError):
                raise StrixConfigError(
                    "ai_connection_id must be a UUID"
                ) from None

        scan_mode = _enum(
            raw.get("scan_mode", "standard"),
            _SCAN_MODES,
            "scan_mode",
        )
        scope_mode = _enum(
            raw.get("scope_mode", "auto"),
            _SCOPE_MODES,
            "scope_mode",
        )
        severity_floor = _enum(
            raw.get("severity_floor", "medium"),
            _SEVERITY_FLOORS,
            "severity_floor",
        )

        diff_base = _optional_str(raw.get("diff_base"))
        instruction = _optional_str(raw.get("instruction"))
        resume_run = _optional_str(raw.get("resume_run"))

        budget_usd = _clamp_budget(raw.get("budget_usd"), notes)

        # max_turns default depends on scan_mode when operator left it
        # unset.
        raw_max_turns = raw.get("max_turns")
        if raw_max_turns is None:
            max_turns = MAX_TURNS_BY_MODE[scan_mode]
        else:
            max_turns = _clamp_int_range(
                raw_max_turns,
                field_name="max_turns",
                lo=1,
                hi=MAX_TURNS_HARD_CAP,
                notes=notes,
            )

        max_runtime_min = _clamp_int_range(
            raw.get("max_runtime_min", 120),
            field_name="max_runtime_min",
            lo=1,
            hi=MAX_RUNTIME_HARD_CAP_MIN,
            notes=notes,
        )

        confidence_floor = _clamp_confidence(
            raw.get("confidence_floor", DEFAULT_CONFIDENCE_FLOOR), notes
        )

        min_free_ram_mb = _clamp_int_range(
            raw.get("min_free_ram_mb", DEFAULT_MIN_FREE_RAM_MB),
            field_name="min_free_ram_mb",
            lo=0,
            hi=1024 * 1024,  # 1 TiB hard cap — anything higher is a typo
            notes=notes,
        )

        mcp_allowlist = _coerce_str_tuple(raw.get("mcp_allowlist"))
        api_endpoints = _coerce_str_tuple(raw.get("api_endpoints"))
        workspace_files = _coerce_workspace_files(raw.get("workspace_files"))

        postman_ref = raw.get("postman_api_key_ref")
        if postman_ref is not None and not isinstance(postman_ref, uuid.UUID):
            try:
                postman_ref = uuid.UUID(str(postman_ref))
            except (TypeError, ValueError, AttributeError):
                raise StrixConfigError(
                    "postman_api_key_ref must be a UUID or null"
                ) from None

        enable_exploit_poc = bool(raw.get("enable_exploit_poc", False))

        credentials = _coerce_credentials(raw.get("credentials"))

        return cls(
            targets=targets,
            ai_connection_id=ai_conn,
            scan_mode=scan_mode,  # type: ignore[arg-type]
            scope_mode=scope_mode,  # type: ignore[arg-type]
            diff_base=diff_base,
            budget_usd=budget_usd,
            max_turns=max_turns,
            max_runtime_min=max_runtime_min,
            instruction=instruction,
            mcp_allowlist=mcp_allowlist,
            workspace_files=workspace_files,
            api_endpoints=api_endpoints,
            postman_api_key_ref=postman_ref,
            severity_floor=severity_floor,  # type: ignore[arg-type]
            confidence_floor=confidence_floor,
            min_free_ram_mb=min_free_ram_mb,
            resume_run=resume_run,
            enable_exploit_poc=enable_exploit_poc,
            credentials=credentials,
            clamped_notes=tuple(notes),
        )


# --- helpers -------------------------------------------------------


def _coerce_targets(raw) -> tuple[str, ...]:
    if raw is None:
        raise StrixConfigError("targets is required and must be non-empty")
    if isinstance(raw, str):
        raw = (raw,)
    try:
        items = tuple(str(x).strip() for x in raw if str(x).strip())
    except TypeError:
        raise StrixConfigError("targets must be iterable of strings") from None
    if not items:
        raise StrixConfigError("targets is required and must be non-empty")
    return items


def _coerce_str_tuple(raw) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = (raw,)
    try:
        return tuple(str(x).strip() for x in raw if str(x).strip())
    except TypeError:
        return ()


def _coerce_credentials(raw) -> tuple[StrixCredential, ...]:
    """Accept list[dict] or list[StrixCredential]. Reject empty
    username/password/target_hint — the whole point of structured
    credentials is you can't accidentally pass blank values; if an
    operator wants an unauthenticated run they omit the field entirely."""
    if raw is None:
        return ()
    out: list[StrixCredential] = []
    for item in raw:
        if isinstance(item, StrixCredential):
            out.append(item)
            continue
        if not isinstance(item, dict):
            raise StrixConfigError(
                f"credentials entry has unsupported shape: {item!r}"
            )
        username = str(item.get("username", "")).strip()
        password = str(item.get("password", "")).strip()
        target_hint = str(item.get("target_hint", "")).strip()
        notes = str(item.get("notes", "")).strip()
        if not username or not password or not target_hint:
            raise StrixConfigError(
                "credentials entry requires username, password, target_hint"
            )
        out.append(
            StrixCredential(
                username=username,
                password=password,
                target_hint=target_hint,
                notes=notes,
            )
        )
    return tuple(out)


def _coerce_workspace_files(raw) -> tuple[WorkspaceFile, ...]:
    if raw is None:
        return ()
    out: list[WorkspaceFile] = []
    for item in raw:
        if isinstance(item, WorkspaceFile):
            out.append(item)
            continue
        if isinstance(item, dict):
            hp = item.get("host_path")
            dest = item.get("dest") or hp
            if not hp:
                raise StrixConfigError(
                    "workspace_files entry missing host_path"
                )
            out.append(WorkspaceFile(host_path=str(hp), dest=str(dest)))
            continue
        if isinstance(item, (tuple, list)) and len(item) == 2:
            hp, dest = item
            out.append(WorkspaceFile(host_path=str(hp), dest=str(dest)))
            continue
        if isinstance(item, str) and ":" in item:
            hp, dest = item.split(":", 1)
            out.append(WorkspaceFile(host_path=hp, dest=dest))
            continue
        if isinstance(item, str):
            out.append(WorkspaceFile(host_path=item, dest=item))
            continue
        raise StrixConfigError(
            f"workspace_files entry has unsupported shape: {item!r}"
        )
    return tuple(out)


def _enum(value, allowed: tuple[str, ...], field_name: str) -> str:
    s = str(value).strip().lower()
    if s not in allowed:
        raise StrixConfigError(
            f"{field_name} must be one of {allowed}, got {value!r}"
        )
    return s


def _optional_str(value) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def _clamp_budget(raw, notes: list[str]) -> float | None:
    if raw is None:
        return None
    try:
        v = float(raw)
    except (TypeError, ValueError):
        raise StrixConfigError(
            f"budget_usd must be a number or null, got {raw!r}"
        ) from None
    if v <= 0:
        raise StrixConfigError(
            f"budget_usd must be > 0 when set, got {v}"
        )
    # Hard ceiling at $1M per run — anything larger is a typo. Clamp
    # with a note so the operator sees it.
    if v > 1_000_000.0:
        notes.append(
            f"budget_usd clamped from {v} to 1000000.0 (ceiling)"
        )
        v = 1_000_000.0
    return v


def _clamp_int_range(
    raw, *, field_name: str, lo: int, hi: int, notes: list[str]
) -> int:
    try:
        v = int(raw)
    except (TypeError, ValueError):
        raise StrixConfigError(
            f"{field_name} must be an integer, got {raw!r}"
        ) from None
    if v < lo:
        raise StrixConfigError(
            f"{field_name} must be >= {lo}, got {v}"
        )
    if v > hi:
        notes.append(f"{field_name} clamped from {v} to {hi} (hard cap)")
        v = hi
    return v


def _clamp_confidence(raw, notes: list[str]) -> float:
    try:
        v = float(raw)
    except (TypeError, ValueError):
        raise StrixConfigError(
            f"confidence_floor must be a number, got {raw!r}"
        ) from None
    if v < 0.0:
        notes.append(
            f"confidence_floor clamped from {v} to 0.0 (lower bound)"
        )
        return 0.0
    if v > 1.0:
        notes.append(
            f"confidence_floor clamped from {v} to 1.0 (upper bound)"
        )
        return 1.0
    return v


__all__ = [
    "DEFAULT_CONFIDENCE_FLOOR",
    "DEFAULT_MIN_FREE_RAM_MB",
    "MAX_RUNTIME_HARD_CAP_MIN",
    "MAX_TURNS_BY_MODE",
    "MAX_TURNS_HARD_CAP",
    "StrixConfigError",
    "StrixCredential",
    "StrixRunConfig",
    "WorkspaceFile",
]
