import logging
import time
from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.diagnostics import ErrorCategory, classify_exception
from app.core.logging import (
    normalize_correlation_id,
    reset_correlation_id,
    sanitize_log_text,
    set_correlation_id,
)

logger = logging.getLogger("autosoc")

CORRELATION_ID_HEADER = "X-Request-ID"


def _sanitize_exception_message(exc: Exception) -> str:
    raw = sanitize_log_text(str(exc or ""), max_length=256)
    return raw if raw else type(exc).__name__


# ---------------------------------------------------------------------------
# Global unhandled-exception handler (500)
# ---------------------------------------------------------------------------

async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a sanitised 500 response — no internal trace or credential exposed."""
    category = classify_exception(exc)
    logger.error(
        "Unhandled Exception on %s %s [category=%s type=%s]: %s",
        request.method,
        request.url.path,
        category.value,
        type(exc).__name__,
        _sanitize_exception_message(exc),
    )
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    headers = {CORRELATION_ID_HEADER: cid} if isinstance(cid, str) and cid else None
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"message": "Internal Server Error"},
        headers=headers,
    )


# ---------------------------------------------------------------------------
# 422 Validation error handler
# ---------------------------------------------------------------------------

async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """
    Replace FastAPI's default verbose Pydantic 422 response with a consistent
    structure that matches the rest of the API's error format.
    """
    errors = []
    for err in exc.errors():
        errors.append(
            {
                "field": " -> ".join(str(loc) for loc in err.get("loc", [])),
                "message": sanitize_log_text(err.get("msg", ""), max_length=256),
                "type": str(err.get("type", "")),
            }
        )
    logger.warning(
        "Request validation failed on %s %s [category=%s]: %s",
        request.method,
        request.url.path,
        ErrorCategory.VALIDATION_ERROR.value,
        errors,
    )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"message": "Validation error", "errors": errors},
    )


# ---------------------------------------------------------------------------
# 404 Not-found handler
# ---------------------------------------------------------------------------

async def not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    Return a consistent 404 response body.
    Only handles genuine 404 Not Found status; all other HTTP exceptions
    (e.g. 503 from the readiness endpoint) pass through normally.
    """
    from starlette.exceptions import HTTPException as StarletteHTTPException
    if isinstance(exc, StarletteHTTPException) and exc.status_code != 404:
        # Let FastAPI/Starlette handle non-404 HTTP exceptions normally
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None),
        )
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"message": "Not found"},
    )


# ---------------------------------------------------------------------------
# Event ingestion domain error handlers (409 / 500)
# ---------------------------------------------------------------------------

async def duplicate_ingestion_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a consistent 409 Conflict when an ingestion_id is submitted twice."""
    logger.warning(
        "Duplicate ingestion_id conflict on %s %s [category=%s]",
        request.method,
        request.url.path,
        ErrorCategory.CONFLICT_ERROR.value,
    )
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"message": "Duplicate ingestion_id: event envelope already exists"},
    )


async def persistence_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a sanitised 500 response on storage failures without exposing DB details or credentials."""
    category = classify_exception(exc)
    logger.error(
        "Persistence error on %s %s [category=%s type=%s]",
        request.method,
        request.url.path,
        category.value,
        type(exc).__name__,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"message": "Internal Server Error"},
    )


# ---------------------------------------------------------------------------
# Request / response logging & correlation middleware
# ---------------------------------------------------------------------------

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Attach a validated per-request correlation ID and log HTTP method, path,
    status code, and duration.

    Sensitive headers (Authorization, Cookie, X-API-Key) and request bodies
    are intentionally NOT logged to avoid credential exposure.
    """

    async def dispatch(self, request: Request, call_next):
        raw_cid = request.headers.get(CORRELATION_ID_HEADER) or request.headers.get("X-Correlation-ID")
        correlation_id = normalize_correlation_id(raw_cid)
        request.state.correlation_id = correlation_id
        token = set_correlation_id(correlation_id)
        start = time.perf_counter()
        try:
            try:
                response = await call_next(request)
            except Exception as exc:
                response = await global_exception_handler(request, exc)
        finally:
            reset_correlation_id(token)

        duration_ms = (time.perf_counter() - start) * 1000
        response.headers[CORRELATION_ID_HEADER] = correlation_id
        # Re-bind briefly so HTTP completion log line carries the request correlation_id
        log_token = set_correlation_id(correlation_id)
        try:
            logger.info(
                "HTTP %s %s -> %d (%.1fms)",
                request.method,
                request.url.path,
                response.status_code,
                duration_ms,
            )
        finally:
            reset_correlation_id(log_token)
        return response
