from typing import AbstractSet, Any, Dict
import logging
import time
from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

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


def _correlation_headers(request: Request, extra: dict[str, str] | None = None) -> dict[str, str] | None:
    headers = dict(extra) if extra else {}
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    if isinstance(cid, str) and cid:
        headers.setdefault(CORRELATION_ID_HEADER, cid)
    return headers or None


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
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"message": "Internal Server Error"},
        headers=_correlation_headers(request),
    )


# ---------------------------------------------------------------------------
# 422 Validation error handler
# ---------------------------------------------------------------------------

def format_pydantic_validation_errors(
    exc: ValidationError | RequestValidationError,
    *,
    prefix: str | None = None,
) -> list[dict[str, str]]:
    """Format Pydantic validation errors with sanitized, length-bounded fields and messages."""
    errors: list[dict[str, str]] = []
    for err in exc.errors():
        loc_tokens = [
            sanitize_log_text(str(loc), max_length=64) or "unsupported"
            for loc in err.get("loc", [])
        ]
        if prefix and (not loc_tokens or loc_tokens[0] != prefix):
            loc_tokens.insert(0, prefix)
        field_str = " -> ".join(loc_tokens) if loc_tokens else (prefix or "request")
        errors.append(
            {
                "field": sanitize_log_text(field_str, max_length=128),
                "message": sanitize_log_text(str(err.get("msg", "Invalid value")), max_length=256),
                "type": sanitize_log_text(str(err.get("type", "")), max_length=64),
            }
        )
    return errors


def format_validation_error_messages(exc: ValidationError) -> list[str]:
    """Return sanitized, single-line 'field: message' strings from a Pydantic ValidationError."""
    formatted = format_pydantic_validation_errors(exc)
    return [
        f"{entry['field']}: {entry['message']}"
        if entry["field"] and entry["field"] != "request"
        else entry["message"]
        for entry in formatted
    ]


def validation_error_response(
    exc: ValidationError,
    *,
    prefix: str,
    request: Request | None = None,
) -> JSONResponse:
    """Build a consistent 422 JSONResponse from a manually caught Pydantic ValidationError."""
    headers = _correlation_headers(request) if request is not None else None
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "message": "Validation error",
            "errors": format_pydantic_validation_errors(exc, prefix=prefix),
        },
        headers=headers,
    )


def reject_unknown_query_params(
    request: Request,
    allowed_keys: AbstractSet[str],
) -> JSONResponse | None:
    """Return a standardized 422 response if the request includes unsupported query keys."""
    unknown_keys = sorted(k for k in request.query_params.keys() if k not in allowed_keys)
    if not unknown_keys:
        return None

    errors: list[dict[str, str]] = []
    for key in unknown_keys:
        has_ctrl = any(ord(ch) < 32 or ord(ch) == 127 for ch in key)
        safe_key = (
            sanitize_log_text(key, max_length=64)
            if len(key) <= 64 and not has_ctrl
            else "unsupported"
        ) or "unsupported"
        errors.append(
            {
                "field": f"query -> {safe_key}",
                "message": f"Unsupported query parameter '{safe_key}'",
                "type": "extra_forbidden",
            }
        )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"message": "Validation error", "errors": errors},
        headers=_correlation_headers(request),
    )


class PayloadTooLargeError(Exception):
    """Raised when an HTTP request body exceeds the configured byte budget."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(f"Request payload exceeds maximum allowed size of {max_bytes} bytes")


async def payload_too_large_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a consistent 413 response when a request exceeds MAX_REQUEST_BODY_BYTES."""
    max_bytes = getattr(exc, "max_bytes", None)
    logger.warning(
        "Request payload too large on %s %s [category=%s max_bytes=%s]",
        request.method,
        request.url.path,
        ErrorCategory.VALIDATION_ERROR.value,
        max_bytes,
    )
    content: dict[str, object] = {"message": "Request payload too large"}
    if isinstance(max_bytes, int):
        content["max_bytes"] = max_bytes
    return JSONResponse(
        status_code=413,
        content=content,
        headers=_correlation_headers(request),
    )


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """
    Replace FastAPI's default verbose Pydantic 422 response with a consistent
    structure that matches the rest of the API's error format.
    """
    errors = format_pydantic_validation_errors(exc)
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
        headers=_correlation_headers(request),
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
        # Let FastAPI/Starlette handle non-404 HTTP exceptions cleanly
        content: Dict[str, Any] = {"detail": exc.detail}
        if request.url.path.startswith(
            ("/api/v1/threat-intelligence", "/api/v1/mitre", "/api/v1/knowledge")
        ):
            if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS and isinstance(exc.detail, str):
                content["error_code"] = "rate_limit_exceeded"
            elif (
                exc.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN)
                and isinstance(exc.detail, str)
            ):
                content["error_code"] = "authorization_failure"
        return JSONResponse(
            status_code=exc.status_code,
            content=content,
            headers=_correlation_headers(request, getattr(exc, "headers", None)),
        )
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"message": "Not found"},
        headers=_correlation_headers(request),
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
        headers=_correlation_headers(request),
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
        headers=_correlation_headers(request),
    )


async def invalid_detection_transition_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a consistent 409 Conflict for disallowed detection lifecycle transitions."""
    current_status = sanitize_log_text(getattr(exc, "current_status", ""), max_length=32)
    target_status = sanitize_log_text(getattr(exc, "target_status", ""), max_length=32)
    custom_message = sanitize_log_text(getattr(exc, "message", "") or "", max_length=256)
    message = (
        custom_message
        if custom_message
        else f"Invalid lifecycle transition from '{current_status}' to '{target_status}'"
    )
    logger.warning(
        "Invalid lifecycle transition conflict on %s %s (%s -> %s) [category=%s]",
        request.method,
        request.url.path,
        current_status,
        target_status,
        ErrorCategory.CONFLICT_ERROR.value,
    )
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"message": message},
        headers=_correlation_headers(request),
    )


invalid_lifecycle_transition_handler = invalid_detection_transition_handler


# ---------------------------------------------------------------------------
# Request / response logging & correlation middleware
# ---------------------------------------------------------------------------

class RequestLoggingMiddleware:
    """
    Pure ASGI middleware that attaches a validated per-request correlation ID
    and logs HTTP method, path, status code, and duration while preserving
    cancellation semantics.

    Sensitive headers (Authorization, Cookie, X-API-Key) and request bodies
    are intentionally NOT logged to avoid credential exposure.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        raw_cid = headers.get(CORRELATION_ID_HEADER) or headers.get("X-Correlation-ID")
        correlation_id = normalize_correlation_id(raw_cid)
        state = scope.setdefault("state", {})
        state["correlation_id"] = correlation_id

        status_code: int | None = None

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                mutable_headers = MutableHeaders(scope=message)
                mutable_headers[CORRELATION_ID_HEADER] = correlation_id
            await send(message)

        token = set_correlation_id(correlation_id)
        start = time.perf_counter()
        try:
            try:
                await self.app(scope, receive, send_wrapper)
            except Exception as exc:
                if status_code is not None:
                    raise
                response = await global_exception_handler(Request(scope, receive=receive), exc)
                await response(scope, receive, send_wrapper)
        finally:
            reset_correlation_id(token)

        if status_code is not None:
            duration_ms = (time.perf_counter() - start) * 1000
            log_token = set_correlation_id(correlation_id)
            try:
                logger.info(
                    "HTTP %s %s -> %d (%.1fms)",
                    scope.get("method", "GET"),
                    scope.get("path", "/"),
                    status_code,
                    duration_ms,
                )
            finally:
                reset_correlation_id(log_token)


class RequestSizeLimitMiddleware:
    """
    Pure ASGI middleware enforcing hard HTTP request body limits and rejecting
    malformed, negative, or conflicting Content-Length headers prior to body parsing.
    """

    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be a positive integer")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        content_length_values = headers.getlist("content-length")
        if len(content_length_values) > 1:
            response = JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"message": "Duplicate or conflicting Content-Length headers"},
                headers=_correlation_headers(Request(scope)),
            )
            await response(scope, receive, send)
            return

        if content_length_values:
            stripped = content_length_values[0].strip()
            if not stripped or not stripped.isascii() or not stripped.isdigit():
                response = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"message": "Invalid Content-Length header"},
                    headers=_correlation_headers(Request(scope)),
                )
                await response(scope, receive, send)
                return

            declared_length = int(stripped)
            if declared_length > self.max_body_bytes:
                response = await payload_too_large_handler(
                    Request(scope), PayloadTooLargeError(self.max_body_bytes)
                )
                await response(scope, receive, send)
                return

        bytes_received = 0
        response_started = False
        limit_exceeded = False

        async def limited_receive() -> Message:
            nonlocal bytes_received, limit_exceeded
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body") or b""
                bytes_received += len(chunk)
                if bytes_received > self.max_body_bytes:
                    limit_exceeded = True
                    raise PayloadTooLargeError(self.max_body_bytes)
            return message

        async def track_send(message: Message) -> None:
            nonlocal response_started
            # If FastAPI's internal body-parser caught PayloadTooLargeError and
            # started emitting a generic 400 response, drop it so we return 413 below.
            if limit_exceeded and not response_started:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, track_send)
        except PayloadTooLargeError as exc:
            if response_started:
                raise
            response = await payload_too_large_handler(Request(scope), exc)
            await response(scope, receive, send)
            return

        if limit_exceeded and not response_started:
            response = await payload_too_large_handler(
                Request(scope), PayloadTooLargeError(self.max_body_bytes)
            )
            await response(scope, receive, send)
