from __future__ import annotations

from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.config import get_settings
from app.core.limits import limiter
from app.core.middleware import RequestIDMiddleware, SecurityHeadersMiddleware
from app.core.websocket import ws_run_handler
from app.database import engine
from app.models import (  # noqa: F401
    APIKey,
    AuditEntry,
    Engagement,
    EngagementRun,
    Finding,
    LoginAttempt,
    Organization,
    RefreshToken,
    ScopeItem,
    User,
)
from app.routers import admin as admin_router
from app.routers import assets as assets_router
from app.routers import audit as audit_router
from app.routers import auth as auth_router
from app.routers import credentials as credentials_router
from app.routers import engagements as engagements_router
from app.routers import findings as findings_router
from app.routers import modules as modules_router
from app.routers import organizations as organizations_router
from app.routers import reports as reports_router
from app.routers import runs as runs_router
from app.routers import sbom as sbom_router
from app.routers import scope as scope_router
from app.routers import users as users_router

logger = structlog.get_logger(__name__)
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("drift.startup", version=settings.APP_VERSION, env=settings.ENVIRONMENT)
    if settings.placeholder_secrets:
        # The example values are public, so anyone could forge an admin token.
        raise RuntimeError(
            "Set real values before starting: " + ", ".join(settings.placeholder_secrets)
        )
    # Register all plugins on startup
    from app.plugins.registry import register_all_plugins

    register_all_plugins()
    yield
    await engine.dispose()
    logger.info("drift.shutdown")


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        openapi_url="/api/openapi.json",
        docs_url="/api/docs" if settings.DEBUG else None,
        redoc_url="/api/redoc" if settings.DEBUG else None,
        lifespan=lifespan,
    )

    # -- Rate limiting --
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    # -- Middleware (outermost last) --
    app.add_middleware(SlowAPIMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    # -- Routers --
    app.include_router(auth_router.router, prefix="/api")
    app.include_router(users_router.router, prefix="/api")
    app.include_router(audit_router.router, prefix="/api")
    app.include_router(admin_router.router, prefix="/api")
    app.include_router(engagements_router.router, prefix="/api")
    app.include_router(scope_router.router, prefix="/api")
    app.include_router(runs_router.router, prefix="/api")
    app.include_router(assets_router.router, prefix="/api")
    app.include_router(credentials_router.router, prefix="/api")
    app.include_router(findings_router.router, prefix="/api")
    app.include_router(reports_router.router, prefix="/api")
    app.include_router(modules_router.router, prefix="/api")
    app.include_router(organizations_router.router, prefix="/api")
    app.include_router(sbom_router.router, prefix="/api")

    # -- Health --
    @app.get("/api/health", tags=["meta"])
    async def health():
        return {"status": "ok", "version": settings.APP_VERSION}

    @app.websocket("/ws/runs/{run_id}")
    async def ws_run(websocket: WebSocket, run_id: str, after: int = 0):
        await ws_run_handler(websocket, run_id, after)

    return app


app = create_app()
