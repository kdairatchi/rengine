from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi_pagination import add_pagination
from sqlalchemy.exc import DBAPIError

from app.api import openapi
from app.api.deps import access_key_gate
from app.api.router import router as api_router
from app.config import API_V1_PREFIX, settings
from app.core import ai_ledger
from app.core.body_limit import BodySizeLimitMiddleware
from app.core.database import check_capacity
from app.core.db_errors import data_exception_handler, timeout_handler
from app.core.redis_sse_bridge import RedisSSEBridge
from app.core.sanitize import RejectNulMiddleware
from app.core.secret_errors import secret_decryption_handler
from app.core.security import signing_key
from app.core.throttle import GlobalRateLimitMiddleware
from app.core.validation_errors import validation_error_handler
from app.utils.helpers import create_initial_admin
from shared.config import APP_NAME, APP_VERSION
from shared.logging import get_logger, setup_logging
from shared.services.scan_scope import covering_stages
from shared.utils.crypto import SecretDecryptionError

setup_logging(level=settings.LOG_LEVEL)
logger = get_logger(__name__)
redis_sse_bridge = RedisSSEBridge(settings.redis_url)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Starting Backend...")
    try:
        signing_key()
        ai_ledger.install()
        await create_initial_admin()
        await check_capacity()
        covering_stages()
        await redis_sse_bridge.start()
        # Marketplace sync — auto-upsert one row per ARTIFACT_PROVIDER
        # so the fleet is visible in /marketplace/packs from first boot.
        # Best-effort: a DB blip here should NOT block the API coming
        # up; the rows seed on the next request path too.
        try:
            from app.core.database import async_db_session
            from app.services.marketplace import MarketplaceService
            from stages.artifact_analysis.providers import (
                ARTIFACT_PROVIDERS as _ARTIFACT_PROVIDERS,
            )

            seed: list[tuple[str, str, str]] = []
            for i, p in enumerate(_ARTIFACT_PROVIDERS):
                cap = getattr(p, "capability_name", None)
                if not isinstance(cap, str) or not cap.strip():
                    logger.error(
                        "marketplace seed: provider index %d (%s) is missing "
                        "a capability_name attribute; skipping",
                        i,
                        type(p).__name__,
                    )
                    continue
                desc = (getattr(p, "__doc__", "") or "").strip()
                seed.append((cap, cap, desc or "Artifact-analysis provider."))
            async with async_db_session() as _session:
                await MarketplaceService(_session).sync_artifact_providers(seed)
        except Exception as _mkt_exc:  # noqa: BLE001
            logger.warning(
                "marketplace artifact-provider sync skipped: %s", _mkt_exc
            )

        # Marketplace sync — one BINARY pack per VulnScanner (nuclei,
        # krait, npm_audit, ...). Also probes availability() so the
        # Marketplace UI's health column reflects "binary present on
        # worker" without the operator having to click each row.
        try:
            from app.core.database import async_db_session
            from app.services.marketplace import MarketplaceService
            from shared.definitions.vulnerabilities import SCANNER_LABELS
            from shared.models.marketplace import MarketplacePackHealth
            from stages.dast_scan.scanners import scanners as _dast_scanners
            from stages.vulnerability_scan.scanners import scanners as _scanners

            # Union both registries. DAST scanners share the VulnScanner base,
            # so they surface the same way; vuln_scan wins on slug collision.
            registry: dict[str, type] = {**_dast_scanners(), **_scanners()}
            scanner_seed: list[tuple[str, str, str, str | None]] = []
            availability: dict[str, tuple[bool, str | None]] = {}
            for slug, cls in registry.items():
                label = SCANNER_LABELS.get(slug, cls.label)
                desc = (getattr(cls, "__doc__", "") or "").strip().splitlines()
                desc_str = desc[0] if desc else "Vulnerability scanner."
                binary = getattr(cls, "binary", None)
                scanner_seed.append((slug, label, desc_str, binary))
                # Probe availability WITHOUT constructing the scanner (no ctx).
                import shutil
                from tools.runner import tool_path
                if binary:
                    found = shutil.which(binary, path=tool_path())
                    availability[slug] = (
                        bool(found),
                        None if found else f"{binary} not on worker PATH",
                    )
                else:
                    availability[slug] = (True, None)
            async with async_db_session() as _session:
                svc = MarketplaceService(_session)
                await svc.sync_vuln_scanners(scanner_seed)
                for slug, (ok, note) in availability.items():
                    await svc.set_health(
                        slug,
                        MarketplacePackHealth.HEALTHY
                        if ok
                        else MarketplacePackHealth.UNHEALTHY,
                        note,
                    )
        except Exception as _mkt_exc:  # noqa: BLE001
            logger.warning(
                "marketplace vuln-scanner sync skipped: %s", _mkt_exc
            )
    except Exception as e:
        logger.exception("Failed to initialize the application: %s", e)
        raise e
    yield
    logger.info("Shutting down reNgine Backend...")
    await redis_sse_bridge.stop()


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    lifespan=lifespan,
    dependencies=[Depends(access_key_gate)],
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
)


if "*" in settings.CORS_ORIGINS:
    msg = "CORS_ORIGINS must be an explicit allowlist (no '*') when credentials are enabled"
    raise ValueError(msg)

app.add_exception_handler(DBAPIError, data_exception_handler)
app.add_exception_handler(TimeoutError, timeout_handler)
app.add_exception_handler(SecretDecryptionError, secret_decryption_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)

app.add_middleware(BodySizeLimitMiddleware)
app.add_middleware(GlobalRateLimitMiddleware)
app.add_middleware(RejectNulMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=API_V1_PREFIX)
add_pagination(app)
openapi.install(app)


@app.get("/")
async def root():
    return {"message": "reNgine API"}
