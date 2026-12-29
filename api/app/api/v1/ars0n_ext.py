"""Compat shim for the ars0n framework browser extension.

The ars0n extension (vendor/ars0n/extension/) is the operator's chosen
MV3 capture client. Rather than rewrite it against the fork's native
/api/v1/connectors contract, this router exposes the ars0n endpoint
shape on top of the fork's existing BROWSER_EXTENSION connector
pipeline. Point the ars0n popup's apiBase at
http://host/api/v1/ars0n-ext and everything just works.

Everything here is a thin translator — zero new models, zero new
ingest paths. captures flow:

    ars0n ext  →  /ars0n-ext/manual-crawl/capture/batch
                    │
                    ▼  _to_ingest_item() per capture
                 IngestRequest(items=[IngestItem, ...])
                    │
                    ▼
                 ConnectorService.ingest()
                    │
                    ▼
                 ConnectorCandidate rows → proxy_sync → Endpoint rows

Auth recordings capture Set-Cookie / Authorization headers across a
multi-request login flow, then write the resulting bag of credentials
to the Connector's bound ScanContext.auth sealed column on stop —
subsequent scans launched from that context then speak those
credentials. (A follow-up commit will persist the in-flight recording
state across worker restarts; today it lives in a module-level dict,
which is enough for a single operator doing a sub-15-min login capture.)
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field as PydanticField
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.client_ip import client_id
from app.core.database import get_session
from app.core.ratelimit import record_failure, too_many_attempts
from app.services.connector import ConnectorError, ConnectorService
from connectors import auth as connector_auth
from shared.definitions.connectors import ConnectorKind, SourceTool
from shared.models.connector import (
    IngestItem,
    IngestRequest,
    IngestResult,
)
from shared.models.scan_context import AuthConfig, AuthHeader, ScanContext
from shared.models.target import Target
from shared.utils.datetime import utc_now

router = APIRouter(prefix="/ars0n-ext", tags=["ars0n-ext"])

TOKEN_ATTEMPT_LIMIT = 10
TOKEN_ATTEMPT_WINDOW = 60


# ---------- dependency wiring ----------


def _service(session: Annotated[AsyncSession, Depends(get_session)]) -> ConnectorService:
    return ConnectorService(session)


async def _authenticate(
    service: ConnectorService, request: Request, header: str | None
):
    """Same token flow the native /connectors/* routes use."""
    row = await service.authenticate(connector_auth.from_header(header))
    if row is None:
        key = f"ars0n-ext:token:{client_id(request)}"
        await too_many_attempts(key, limit=TOKEN_ATTEMPT_LIMIT)
        await record_failure(key, window_seconds=TOKEN_ATTEMPT_WINDOW)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown ars0n-ext connector token.",
        )
    if row.kind != ConnectorKind.BROWSER_EXTENSION.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token is not bound to a browser-extension connector.",
        )
    if row.paused:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Connector is paused."
        )
    return row


# ---------- ars0n payload shapes (what the ext sends) ----------


class ArsCaptureBlob(BaseModel):
    """Set only for bodies worth keeping; base64 may be empty on dedup."""

    model_config = ConfigDict(extra="ignore")
    sha256: str | None = None
    base64: str | None = ""
    size: int | None = None


class ArsCapture(BaseModel):
    """The ars0n ext's per-request capture object. Fields documented in
    vendor/ars0n/extension/background.js around line 287."""

    model_config = ConfigDict(extra="ignore")

    url: str
    endpoint: str | None = None
    method: str = "GET"
    statusCode: int = 0
    headers: dict[str, str] = PydanticField(default_factory=dict)
    responseHeaders: dict[str, str] = PydanticField(default_factory=dict)
    postData: str | None = None
    requestBodyTruncated: bool = False
    responseBody: str | None = None
    responseBodyTruncated: bool = False
    responseBodyBlob: ArsCaptureBlob | None = None
    getParams: list[dict[str, Any]] | None = None
    postParams: list[dict[str, Any]] | None = None
    bodyType: str | None = None
    mimeType: str | None = None
    graphqlOperation: str | None = None
    resourceType: str | None = None
    initiator: str | None = None
    redirectChain: list[Any] | None = None
    error: str | None = None
    durationMs: int = 0
    tabId: int | None = None
    timestamp: str | None = None
    sources: list[str] | None = None


class ArsStartBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    targetUrl: str
    scopeTargetId: uuid.UUID


class ArsCaptureBatchBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sessionId: str
    captures: list[ArsCapture] = PydanticField(default_factory=list, max_length=500)


class ArsHeartbeatBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sessionId: str
    stats: dict[str, Any] = PydanticField(default_factory=dict)


class ArsStopBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sessionId: str
    stats: dict[str, Any] | None = None


class ArsAuthStartBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    targetUrl: str
    scopeTargetId: uuid.UUID


class ArsAuthCaptureBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sessionId: str
    captures: list[ArsCapture] = PydanticField(default_factory=list, max_length=500)


class ArsScopeTargetReadBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str | None = None
    id: uuid.UUID | None = None


# ---------- response shapes the ext expects ----------


class ArsStartResult(BaseModel):
    sessionId: str
    scopeTargetId: uuid.UUID
    scopeHosts: list[str] = PydanticField(default_factory=list)


class ArsCaptureResult(BaseModel):
    accepted: int
    novel: int
    dropped: int
    endpointCount: int = 0
    requestCount: int = 0


class ArsHeartbeatResult(BaseModel):
    ok: bool = True
    endpointCount: int = 0
    requestCount: int = 0


class ArsHostsResult(BaseModel):
    hosts: list[str] = PydanticField(default_factory=list)


class ArsAuthActiveResult(BaseModel):
    active: bool
    sessionId: str | None = None
    scopeTargetId: uuid.UUID | None = None
    startedAt: datetime | None = None


class ArsHealthResult(BaseModel):
    ok: bool = True
    service: str = "ars0n-ext-compat"


# ---------- in-memory auth-recording state ----------
#
# A recording is short-lived (seconds to minutes) and tied to a single
# operator browser session, so module-level state is fine for v1. If
# the api worker restarts mid-recording, the operator re-records; the
# ext's own heartbeat loop will notice the server forgot and start a
# fresh recording.

_AUTH_RECORDINGS: dict[str, dict[str, Any]] = {}


def _recording_key(connector_id: uuid.UUID, scope_target_id: uuid.UUID) -> str:
    return f"{connector_id}:{scope_target_id}"


# ---------- translator: ars0n capture → native IngestItem ----------


def _params_as_names(params: list[dict[str, Any]] | None) -> list[str]:
    if not params:
        return []
    out: list[str] = []
    for p in params:
        name = p.get("name") if isinstance(p, dict) else None
        if name and isinstance(name, str):
            out.append(name[:120])
    # IngestItem caps at 40 names
    return list(dict.fromkeys(out))[:40]


def _is_authenticated(capture: ArsCapture) -> bool:
    headers = {k.lower(): v for k, v in (capture.headers or {}).items()}
    if headers.get("authorization"):
        return True
    cookie = headers.get("cookie") or ""
    # Treat session-ish cookies as auth; cheap heuristic that avoids
    # calling Set-Cookie noise an "authenticated" request.
    for marker in ("session", "sess", "sid", "token", "auth", "jwt"):
        if marker in cookie.lower():
            return True
    return False


def _content_length(capture: ArsCapture) -> int | None:
    rh = {k.lower(): v for k, v in (capture.responseHeaders or {}).items()}
    raw = rh.get("content-length")
    try:
        return int(raw) if raw else None
    except (TypeError, ValueError):
        return None


def _to_ingest_item(capture: ArsCapture) -> IngestItem | None:
    try:
        observed = (
            datetime.fromisoformat(capture.timestamp.replace("Z", "+00:00"))
            if capture.timestamp
            else None
        )
    except (TypeError, ValueError):
        observed = None

    body_params = _params_as_names(capture.postParams) + _params_as_names(
        capture.getParams
    )

    request_sample = None
    if capture.postData:
        request_sample = capture.postData[:4000]

    try:
        return IngestItem(
            url=capture.url[:2000],
            method=(capture.method or "GET")[:16],
            status_code=capture.statusCode or None,
            content_type=(capture.mimeType or capture.bodyType or None),
            content_length=_content_length(capture),
            title=None,
            authenticated=_is_authenticated(capture),
            source_tool=SourceTool.PROXY.value,
            body_params=body_params[:40],
            request_sample=request_sample,
            observed_at=observed,
        )
    except Exception:  # noqa: BLE001 — any single capture's shape issue is non-fatal
        return None


# ---------- routes ----------


@router.get("/health", response_model=ArsHealthResult)
async def health():
    return ArsHealthResult()


@router.post("/manual-crawl/start", response_model=ArsStartResult)
async def manual_crawl_start(
    body: ArsStartBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    target = await service.session.get(Target, body.scopeTargetId)
    if target is None or target.project_id != row.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="scopeTargetId does not belong to this project.",
        )
    try:
        scope = await service.scope_for(row, target.id)
    except ConnectorError:
        scope = None
    return ArsStartResult(
        sessionId=str(row.id),
        scopeTargetId=target.id,
        scopeHosts=list(scope.include) if scope else [],
    )


@router.post("/manual-crawl/capture/batch", response_model=ArsCaptureResult)
async def manual_crawl_capture_batch(
    body: ArsCaptureBatchBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    # sessionId is the connector id as a string — a mismatch means the
    # ext is talking to a different connector; drop so the ext restarts.
    if body.sessionId != str(row.id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="sessionId does not match this connector.",
        )

    # The ars0n ext does not carry a targetId in each batch — the
    # connector was started against one scope target and the ext's
    # sessionId implies it. Pass target_id=None and let the connector
    # service's ingest() resolve each capture to the right Target by
    # host (the same per-host scope resolution the Burp plugin uses).
    items: list[IngestItem] = []
    for cap in body.captures:
        item = _to_ingest_item(cap)
        if item is not None:
            items.append(item)
    payload = IngestRequest(client="ars0n-ext", target_id=None, items=items)
    try:
        result: IngestResult = await service.ingest(row, payload)
    except ConnectorError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    return ArsCaptureResult(
        accepted=result.accepted,
        novel=result.novel,
        dropped=result.dropped,
        endpointCount=row.candidates,
        requestCount=row.requests_seen,
    )


@router.post("/manual-crawl/heartbeat", response_model=ArsHeartbeatResult)
async def manual_crawl_heartbeat(
    body: ArsHeartbeatBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    if body.sessionId != str(row.id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="sessionId does not match this connector.",
        )
    row.last_seen_at = utc_now()
    row.last_client = "ars0n-ext"
    service.session.add(row)
    await service.session.commit()
    return ArsHeartbeatResult(
        endpointCount=row.candidates, requestCount=row.requests_seen
    )


@router.post("/manual-crawl/stop")
async def manual_crawl_stop(
    body: ArsStopBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    # We deliberately don't pause the connector: the ext calls stop on
    # every browser-tab close, and the operator usually wants the
    # connector to remain available for the next start.
    row.last_seen_at = utc_now()
    service.session.add(row)
    await service.session.commit()
    return {"ok": True, "sessionId": str(row.id)}


@router.post("/manual-crawl/cleanup")
async def manual_crawl_cleanup(
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    # ars0n uses this to signal "results modal opened, drop buffered
    # captures". Nothing to clean on the fork side.
    await _authenticate(service, request, authorization)
    return {"ok": True}


@router.get("/manual-crawl/hosts/{target_id}", response_model=ArsHostsResult)
async def manual_crawl_hosts(
    target_id: uuid.UUID,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    target = await service.session.get(Target, target_id)
    if target is None or target.project_id != row.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not in this project.",
        )
    # Distinct hosts across this connector's candidates for this target.
    from shared.models.connector import ConnectorCandidate  # local import to avoid cycles

    rows = (
        await service.session.execute(
            select(ConnectorCandidate.host)
            .where(
                ConnectorCandidate.connector_id == row.id,
                ConnectorCandidate.target_id == target.id,
            )
            .distinct()
            .limit(500)
        )
    ).all()
    return ArsHostsResult(hosts=sorted({h for (h,) in rows if h}))


# ---------- auth recording ----------


@router.post("/auth-recording/start")
async def auth_recording_start(
    body: ArsAuthStartBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    target = await service.session.get(Target, body.scopeTargetId)
    if target is None or target.project_id != row.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="scopeTargetId does not belong to this project.",
        )
    key = _recording_key(row.id, target.id)
    session_id = uuid.uuid4().hex
    _AUTH_RECORDINGS[key] = {
        "session_id": session_id,
        "scope_target_id": target.id,
        "started_at": utc_now(),
        "last_heartbeat": time.time(),
        "cookies": {},
        "bearer": None,
        "api_key_header": None,
        "captures": 0,
    }
    return {"sessionId": session_id, "scopeTargetId": str(target.id)}


@router.post("/auth-recording/capture")
async def auth_recording_capture(
    body: ArsAuthCaptureBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    recording = _find_recording(row.id, body.sessionId)
    if recording is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Auth recording session not found — start a fresh one.",
        )
    for capture in body.captures:
        _absorb_auth_signal(recording, capture)
    recording["captures"] += len(body.captures)
    recording["last_heartbeat"] = time.time()
    return {"ok": True, "captures": recording["captures"]}


@router.post("/auth-recording/heartbeat")
async def auth_recording_heartbeat(
    body: ArsHeartbeatBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    recording = _find_recording(row.id, body.sessionId)
    if recording is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="No live auth recording."
        )
    recording["last_heartbeat"] = time.time()
    return {"ok": True}


@router.post("/auth-recording/stop")
async def auth_recording_stop(
    body: ArsStopBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    """Finalize the recording and, if the connector is bound to a
    ScanContext, write the captured credentials onto that context's
    auth + extra_headers so subsequent scans launched against that
    context speak the recorded session."""
    row = await _authenticate(service, request, authorization)
    recording = _find_recording(row.id, body.sessionId)
    if recording is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="No live auth recording."
        )
    try:
        wrote_to: str | None = None
        if row.context_id is not None:
            ctx = await service.session.get(ScanContext, row.context_id)
            if ctx is not None:
                _apply_to_scan_context(ctx, recording)
                service.session.add(ctx)
                await service.session.commit()
                wrote_to = str(ctx.id)
        return {
            "ok": True,
            "cookies": len(recording["cookies"]),
            "bearer": bool(recording.get("bearer")),
            "appliedToScanContext": wrote_to,
        }
    finally:
        _drop_recording(row.id, body.sessionId)


@router.get("/auth-recording/active/{scope_target_id}", response_model=ArsAuthActiveResult)
async def auth_recording_active(
    scope_target_id: uuid.UUID,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    key = _recording_key(row.id, scope_target_id)
    rec = _AUTH_RECORDINGS.get(key)
    if rec is None:
        return ArsAuthActiveResult(active=False)
    # Stale after 10 minutes without heartbeat; let the ext start fresh.
    if time.time() - rec["last_heartbeat"] > 600:
        _AUTH_RECORDINGS.pop(key, None)
        return ArsAuthActiveResult(active=False)
    return ArsAuthActiveResult(
        active=True,
        sessionId=rec["session_id"],
        scopeTargetId=scope_target_id,
        startedAt=rec["started_at"],
    )


def _find_recording(
    connector_id: uuid.UUID, session_id: str
) -> dict[str, Any] | None:
    for key, rec in _AUTH_RECORDINGS.items():
        if key.startswith(f"{connector_id}:") and rec["session_id"] == session_id:
            return rec
    return None


def _drop_recording(connector_id: uuid.UUID, session_id: str) -> None:
    for key in list(_AUTH_RECORDINGS.keys()):
        if (
            key.startswith(f"{connector_id}:")
            and _AUTH_RECORDINGS[key]["session_id"] == session_id
        ):
            _AUTH_RECORDINGS.pop(key, None)
            return


def _absorb_auth_signal(recording: dict[str, Any], capture: ArsCapture) -> None:
    """Pull cookies + Authorization out of the captured headers."""
    # Set-Cookie on the RESPONSE establishes session cookies.
    for name, value in (capture.responseHeaders or {}).items():
        if name.lower() == "set-cookie":
            # Set-Cookie may be a comma-joined list in the ext's shape.
            # Parse best-effort: each piece is "name=value; attrs".
            for piece in value.split(","):
                head = piece.split(";", 1)[0].strip()
                if "=" in head:
                    k, v = head.split("=", 1)
                    if k:
                        recording["cookies"][k.strip()] = v.strip()
    # Cookie on the REQUEST (sometimes the only place we see session ids).
    for name, value in (capture.headers or {}).items():
        if name.lower() == "cookie" and value:
            for piece in value.split(";"):
                if "=" in piece:
                    k, v = piece.split("=", 1)
                    if k:
                        recording["cookies"][k.strip()] = v.strip()
        elif name.lower() == "authorization" and value:
            if value.lower().startswith("bearer "):
                recording["bearer"] = value[7:].strip()
            else:
                # Fall back to the raw value under a header_* slot later.
                recording["api_key_header"] = ("Authorization", value)
        elif name.lower() in ("x-api-key", "x-auth-token"):
            recording["api_key_header"] = (name, value)


def _apply_to_scan_context(ctx: ScanContext, recording: dict[str, Any]) -> None:
    """Write the recorded credentials into the scan context so launched
    scans use them. Ordering of precedence: bearer > cookies > api-key
    header. extra_headers always gets a cookie header when we have
    cookies, so tools that only read extra_headers see them too."""
    bearer = recording.get("bearer")
    cookies: dict[str, str] = recording.get("cookies") or {}
    api_key_header: tuple[str, str] | None = recording.get("api_key_header")

    auth = AuthConfig()
    if bearer:
        auth.auth_type = "bearer"
        auth.bearer_token = bearer
    elif cookies:
        auth.auth_type = "cookie"
        auth.cookie_value = "; ".join(
            f"{k}={v}" for k, v in sorted(cookies.items())
        )
    elif api_key_header:
        auth.auth_type = "header"
        auth.header_name = api_key_header[0]
        auth.header_value = api_key_header[1]

    ctx.auth = auth.model_dump()

    headers: list[dict[str, str]] = []
    if cookies:
        headers.append(
            AuthHeader(
                name="Cookie",
                value="; ".join(
                    f"{k}={v}" for k, v in sorted(cookies.items())
                ),
            ).model_dump()
        )
    if api_key_header and not (bearer or cookies):
        # api_key_header already in auth, no need to duplicate.
        pass
    # Keep any operator-authored headers alongside recorded ones.
    existing = list(ctx.extra_headers or [])
    seen_names = {h.get("name", "").lower() for h in headers}
    for h in existing:
        if isinstance(h, dict) and h.get("name", "").lower() not in seen_names:
            headers.append(h)
    ctx.extra_headers = headers


# ---------- scope-rules + scopetarget shims ----------
#
# The ars0n popup calls these during normal operation. We serve
# minimal, correct responses from the fork's native scope model so the
# popup doesn't error.


@router.get("/scope-rules")
async def scope_rules_list(
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    await _authenticate(service, request, authorization)
    return {"rules": []}


@router.get("/scope-rules/{target_id}")
async def scope_rules_for_target(
    target_id: uuid.UUID,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    try:
        scope = await service.scope_for(row, target_id)
    except ConnectorError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return {
        "targetId": str(target_id),
        "include": scope.include,
        "exclude": scope.exclude,
        "fromProgram": scope.from_program,
    }


@router.post("/scopetarget/read")
async def scopetarget_read(
    body: ArsScopeTargetReadBody,
    request: Request,
    service: Annotated[ConnectorService, Depends(_service)],
    authorization: Annotated[str | None, Header()] = None,
):
    row = await _authenticate(service, request, authorization)
    target: Target | None = None
    if body.id is not None:
        target = await service.session.get(Target, body.id)
    elif body.name is not None:
        target = (
            await service.session.execute(
                select(Target).where(
                    Target.project_id == row.project_id,
                    Target.target_value == body.name,
                )
            )
        ).scalar_one_or_none()
    if target is None or target.project_id != row.project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target not found."
        )
    return {
        "id": str(target.id),
        "value": target.target_value,
        "type": target.target_type.value
        if hasattr(target.target_type, "value")
        else str(target.target_type),
    }
