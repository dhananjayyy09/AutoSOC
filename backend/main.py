from typing import Any, Optional

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import settings
from app.core.lifespan import lifespan
from app.core.logging import setup_logging
from app.core.exceptions import (
    global_exception_handler,
    validation_exception_handler,
    payload_too_large_handler,
    not_found_handler,
    duplicate_ingestion_handler,
    persistence_exception_handler,
    invalid_detection_transition_handler,
    PayloadTooLargeError,
    RequestLoggingMiddleware,
    RequestSizeLimitMiddleware,
)
from app.alerts.repository import (
    AlertPersistenceError,
    InvalidAlertTransitionError,
)
from app.detection.repository import (
    DetectionPersistenceError,
    InvalidDetectionTransitionError,
)
from app.detection.results_repository import DetectionResultPersistenceError
from app.events.repository import DuplicateIngestionIdError, EventPersistenceError
from app.incidents.repository import (
    IncidentPersistenceError,
    InvalidIncidentTransitionError,
)
from app.api.health import router as health_router
from app.api.v1.router import api_v1_router


def create_app(settings_override: Optional[Any] = None) -> FastAPI:
    active_settings = settings_override if settings_override is not None else settings
    # Initialise structured logging before the application starts
    setup_logging(log_level=active_settings.LOG_LEVEL)

    app = FastAPI(
        title=active_settings.PROJECT_NAME,
        description="Explainable Multi-Agent AI Platform for Autonomous Security Operations",
        version=active_settings.VERSION,
        lifespan=lifespan,
    )

    # ---- Middleware (outer-to-inner order: last added runs outermost) ----
    # RequestSizeLimitMiddleware sits inside RequestLoggingMiddleware (so oversized 413
    # and bad Content-Length 400 responses receive X-Request-ID/X-Correlation-ID) and
    # inside CORSMiddleware so browser preflight/CORS headers apply consistently.
    cors_origins = active_settings.CORS_ALLOW_ORIGINS
    allow_cors_credentials = "*" not in cors_origins
    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_body_bytes=active_settings.MAX_REQUEST_BODY_BYTES,
    )
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=allow_cors_credentials,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "Authorization",
            "X-Request-ID",
            "X-Correlation-ID",
        ],
        expose_headers=["X-Request-ID", "X-Correlation-ID", "Retry-After"],
    )

    # ---- Exception handlers ----
    app.add_exception_handler(Exception, global_exception_handler)
    app.add_exception_handler(PayloadTooLargeError, payload_too_large_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(StarletteHTTPException, not_found_handler)
    app.add_exception_handler(DuplicateIngestionIdError, duplicate_ingestion_handler)
    app.add_exception_handler(EventPersistenceError, persistence_exception_handler)
    app.add_exception_handler(DetectionPersistenceError, persistence_exception_handler)
    app.add_exception_handler(DetectionResultPersistenceError, persistence_exception_handler)
    app.add_exception_handler(AlertPersistenceError, persistence_exception_handler)
    app.add_exception_handler(IncidentPersistenceError, persistence_exception_handler)
    app.add_exception_handler(
        InvalidDetectionTransitionError, invalid_detection_transition_handler
    )
    app.add_exception_handler(
        InvalidAlertTransitionError, invalid_detection_transition_handler
    )
    app.add_exception_handler(
        InvalidIncidentTransitionError, invalid_detection_transition_handler
    )

    # ---- Routers ----
    # Root health / readiness (consumed by frontend system status)
    app.include_router(health_router, tags=["Health"])

    # API v1
    app.include_router(api_v1_router, prefix=active_settings.API_V1_STR)

    # Controlled staging-only mounting of provisional LLM routes (default False; blocked in production)
    from app.api.v1.endpoints.llm import (
        build_unmounted_provisional_llm_router,
        should_mount_provisional_llm_routes,
    )

    if should_mount_provisional_llm_routes(active_settings):
        app.include_router(
            build_unmounted_provisional_llm_router(),
            prefix=f"{active_settings.API_V1_STR}/llm",
            tags=["LLM (Staging Provisional)"],
        )

    # Controlled staging-only mounting of Phase 5 multi-agent routes (Day 124 PO approved):
    # strictly requires APP_ENV == 'staging' AND AGENTS_ROUTES_ENABLED is True.
    from app.api.v1.endpoints.agents import (
        build_unmounted_phase5_agents_router,
        should_mount_phase5_agent_routes,
    )

    if should_mount_phase5_agent_routes(active_settings):
        app.include_router(
            build_unmounted_phase5_agents_router(),
            prefix=active_settings.API_V1_STR,
            tags=["Phase 5 Multi-Agent (Staging Only)"],
        )

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
