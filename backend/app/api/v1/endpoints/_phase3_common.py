"""
Shared validation, correlation-header, and error-mapping helpers for Phase 3
unmounted read-only endpoints (`threat_intelligence`, `mitre`, `knowledge`).
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from fastapi import Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.core.exceptions import (
    CORRELATION_ID_HEADER,
    reject_unknown_query_params,
    validation_error_response,
)
from app.core.logging import sanitize_log_text
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
)
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
)
from app.threat_intelligence.persistence import (
    PersistenceApprovalRequiredError,
    PersistenceTimeoutError,
    PersistenceUnavailableError,
    PersistenceValidationError,
)

logger = logging.getLogger("autosoc")

_INT_LITERAL_RE = re.compile(r"^-?[0-9]+$")


def correlation_headers(request: Request) -> Optional[Dict[str, str]]:
    """Attach correlation ID header when middleware has populated request.state."""
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    if isinstance(cid, str) and cid:
        return {CORRELATION_ID_HEADER: cid}
    return None


def single_validation_error_response(
    request: Request,
    *,
    field: str,
    message: str,
    error_type: str = "value_error",
) -> JSONResponse:
    """Return consistent 422 payload matching global `validation_exception_handler`."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "message": "Validation error",
            "errors": [
                {
                    "field": field,
                    "message": sanitize_log_text(message, max_length=256),
                    "type": error_type,
                }
            ],
        },
        headers=correlation_headers(request),
    )


def parse_strict_query_int(
    raw: Optional[str],
    *,
    field: str,
    default: int,
    minimum: int,
    maximum: int,
) -> Tuple[Optional[int], Optional[Dict[str, str]]]:
    """Parse an integer query param strictly without float or bool coercion."""
    if raw is None or raw == "":
        return default, None
    cleaned = raw.strip()
    if not _INT_LITERAL_RE.fullmatch(cleaned):
        return None, {
            "field": f"query -> {field}",
            "message": f"{field} must be an integer between {minimum} and {maximum}",
            "type": "int_parsing",
        }
    parsed = int(cleaned)
    if parsed < minimum or parsed > maximum:
        return None, {
            "field": f"query -> {field}",
            "message": f"{field} must be between {minimum} and {maximum}",
            "type": "int_range",
        }
    return parsed, None


def parse_strict_query_bool(
    raw: Optional[str],
    *,
    field: str,
    default: bool,
) -> Tuple[Optional[bool], Optional[Dict[str, str]]]:
    """Parse strict `true`/`false` boolean query strings; reject `1`/`0`/`yes`."""
    if raw is None or raw == "":
        return default, None
    cleaned = raw.strip().lower()
    if cleaned == "true":
        return True, None
    if cleaned == "false":
        return False, None
    return None, {
        "field": f"query -> {field}",
        "message": f"{field} must be 'true' or 'false'",
        "type": "bool_parsing",
    }


def parse_bounded_query_str(
    raw: Optional[str],
    *,
    field: str,
    max_length: int = MAX_SEARCH_LENGTH,
    normalizer: Optional[Callable[[str], str]] = None,
) -> Tuple[Optional[str], Optional[Dict[str, str]]]:
    """Validate bounded query text rejecting control characters and overlong values."""
    if raw is None:
        return None, None
    if has_unsafe_control_chars(raw):
        return None, {
            "field": f"query -> {field}",
            "message": f"{field} contains disallowed control characters",
            "type": "value_error",
        }
    cleaned = raw.strip()
    if not cleaned:
        return None, None
    if len(cleaned) > max_length:
        return None, {
            "field": f"query -> {field}",
            "message": f"{field} must not exceed {max_length} characters",
            "type": "string_too_long",
        }
    if normalizer is not None:
        try:
            cleaned = normalizer(cleaned)
        except Exception as exc:
            return None, {
                "field": f"query -> {field}",
                "message": sanitize_log_text(str(exc), max_length=200),
                "type": "value_error",
            }
    return cleaned, None


def parse_pagination_params(
    request: Request,
    *,
    default_limit: int = DEFAULT_QUERY_LIMIT,
    max_limit: int = MAX_QUERY_LIMIT,
    default_offset: int = DEFAULT_QUERY_OFFSET,
    max_offset: int = MAX_QUERY_OFFSET,
) -> Tuple[int, int, List[Dict[str, str]]]:
    """Extract and validate bounded `limit` and `offset` from raw query strings."""
    errors: List[Dict[str, str]] = []
    limit_val, limit_err = parse_strict_query_int(
        request.query_params.get("limit"),
        field="limit",
        default=default_limit,
        minimum=1,
        maximum=max_limit,
    )
    if limit_err:
        errors.append(limit_err)
    offset_val, offset_err = parse_strict_query_int(
        request.query_params.get("offset"),
        field="offset",
        default=default_offset,
        minimum=0,
        maximum=max_offset,
    )
    if offset_err:
        errors.append(offset_err)
    return (
        limit_val if limit_val is not None else default_limit,
        offset_val if offset_val is not None else default_offset,
        errors,
    )


def map_service_exception_response(
    request: Request,
    exc: BaseException,
    *,
    context: str,
) -> JSONResponse:
    """
    Map persistence, Qdrant, timeout, malformed stored data, and unexpected internal
    exceptions into sanitized bounded HTTP responses without leaking secrets/payloads.
    """
    headers = correlation_headers(request)
    if isinstance(exc, ValidationError):
        logger.error(
            "Malformed stored data encountered in Phase 3 service",
            extra={"context": context, "error_type": type(exc).__name__},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Malformed or invalid stored knowledge record",
                "error_code": "malformed_stored_data",
            },
            headers=headers,
        )
    if isinstance(exc, (PersistenceValidationError, KnowledgeValidationError, ValueError)):
        logger.warning(
            "Phase 3 validation failure",
            extra={"context": context, "error_type": type(exc).__name__},
        )
        return single_validation_error_response(
            request,
            field="request",
            message=sanitize_log_text(str(exc), max_length=200) or "Invalid request parameter",
        )
    if isinstance(exc, (PersistenceTimeoutError, KnowledgeStorageTimeoutError, TimeoutError)):
        logger.warning(
            "Phase 3 dependency timeout",
            extra={"context": context, "error_type": type(exc).__name__},
        )
        return JSONResponse(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            content={
                "detail": "Knowledge or Threat Intelligence storage request timed out",
                "error_code": "dependency_timeout",
            },
            headers=headers,
        )
    if isinstance(
        exc,
        (
            PersistenceApprovalRequiredError,
            PersistenceUnavailableError,
            KnowledgeStorageUnavailableError,
        ),
    ):
        logger.warning(
            "Phase 3 dependency unavailable or disabled",
            extra={"context": context, "error_type": type(exc).__name__},
        )
        if isinstance(exc, KnowledgeStorageUnavailableError):
            diag_code = "qdrant_unavailable"
        elif isinstance(exc, PersistenceUnavailableError):
            lowered_msg = str(exc).lower()
            if "postgres" in lowered_msg or "database" in lowered_msg:
                diag_code = "postgres_unavailable"
            elif "qdrant" in lowered_msg:
                diag_code = "qdrant_unavailable"
            elif "disabled" in lowered_msg:
                diag_code = "feature_disabled"
            else:
                diag_code = "service_unavailable"
        safe_detail = (
            "PostgreSQL persistence dependency temporarily unavailable"
            if diag_code == "postgres_unavailable"
            else sanitize_log_text(
                re.sub(r"://([^:\s/@]+):([^@\s]+)@", r"://\1:[REDACTED]@", str(exc)),
                max_length=200,
            )
            or "Service temporarily unavailable"
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": safe_detail,
                "error_code": diag_code,
            },
            headers=headers,
        )

    logger.error(
        "Unexpected internal error in Phase 3 read-only endpoint",
        extra={"context": context, "error_type": type(exc).__name__},
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "Internal error processing stored knowledge metadata",
            "error_code": "internal_server_error",
        },
        headers=headers,
    )


def validation_errors_json_response(
    request: Request, errors: Iterable[Dict[str, str]]
) -> JSONResponse:
    """Return 422 response for accumulated query validation issues."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"message": "Validation error", "errors": list(errors)},
        headers=correlation_headers(request),
    )


__all__ = [
    "correlation_headers",
    "map_service_exception_response",
    "parse_bounded_query_str",
    "parse_pagination_params",
    "parse_strict_query_bool",
    "parse_strict_query_int",
    "reject_unknown_query_params",
    "single_validation_error_response",
    "validation_errors_json_response",
]
