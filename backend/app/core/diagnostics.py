"""
AutoSOC - Internal Error Classification & Dependency Health Diagnostics (Day 16)

Provides lightweight, in-process diagnostic classification and dependency
transition tracking without introducing external monitoring vendors or exposing
secrets in logs or API responses.
"""

import asyncio
from datetime import datetime, timezone
from enum import Enum
import logging
import threading
from typing import Any, Dict, Optional
from weakref import WeakKeyDictionary

from app.core.logging import sanitize_log_text


class LoopAsyncLock:
    """Provides a per-event-loop asyncio.Lock safe across repeated asyncio.run() calls."""

    def __init__(self) -> None:
        self._locks: "WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = WeakKeyDictionary()

    def get(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[loop] = lock
        return lock

logger = logging.getLogger("autosoc")


class ErrorCategory(str, Enum):
    """Standardized internal error classification for diagnostics and logging."""

    CONFIGURATION_ERROR = "configuration_error"
    DEPENDENCY_TIMEOUT = "dependency_timeout"
    DEPENDENCY_CONNECTION_ERROR = "dependency_connection_error"
    EXTERNAL_SERVICE_ERROR = "external_service_error"
    VALIDATION_ERROR = "validation_error"
    CONFLICT_ERROR = "conflict_error"
    HTTP_ERROR = "http_error"
    NOT_INITIALIZED = "not_initialized"
    UNEXPECTED_INTERNAL_ERROR = "unexpected_internal_error"


def iter_exception_chain(exc: Optional[BaseException]):
    """Yield an exception and its wrapped cause/context/source exceptions without cycles."""
    if exc is None:
        return
    stack = [exc]
    seen: set[int] = set()
    while stack:
        curr = stack.pop()
        obj_id = id(curr)
        if obj_id in seen:
            continue
        seen.add(obj_id)
        yield curr
        for attr in ("source", "__cause__", "__context__"):
            nested = getattr(curr, attr, None)
            if isinstance(nested, BaseException) and id(nested) not in seen:
                stack.append(nested)
        group_excs = getattr(curr, "exceptions", None)
        if isinstance(group_excs, (tuple, list)):
            for nested in group_excs:
                if isinstance(nested, BaseException) and id(nested) not in seen:
                    stack.append(nested)


def is_timeout_exception(exc: Optional[BaseException]) -> bool:
    """Return True if exc or any wrapped cause/source represents a timeout."""
    for item in iter_exception_chain(exc):
        type_name = type(item).__name__.lower()
        if isinstance(item, (TimeoutError, asyncio.TimeoutError)) or "timeout" in type_name:
            return True
    return False


def classify_exception(exc: BaseException) -> ErrorCategory:
    """Classify an exception into a standardized internal ErrorCategory."""
    type_name = type(exc).__name__.lower()
    module_name = (getattr(type(exc), "__module__", "") or "").lower()

    if is_timeout_exception(exc):
        return ErrorCategory.DEPENDENCY_TIMEOUT
    if "duplicateingestion" in type_name:
        return ErrorCategory.CONFLICT_ERROR
    if "requestvalidationerror" in type_name or (
        "validationerror" in type_name and "pydantic" in module_name
    ):
        return ErrorCategory.VALIDATION_ERROR
    if "threatintelprovider" in type_name or "httpstatuserror" in type_name:
        return ErrorCategory.EXTERNAL_SERVICE_ERROR
    if "httpexception" in type_name:
        return ErrorCategory.HTTP_ERROR
    if (
        isinstance(exc, (ConnectionError, OSError))
        or "eventpersistence" in type_name
        or "sqlalchemy" in module_name
        or "asyncpg" in module_name
        or "redis" in module_name
        or "qdrant" in module_name
        or "kafka" in module_name
        or "connection" in type_name
    ):
        return ErrorCategory.DEPENDENCY_CONNECTION_ERROR
    return ErrorCategory.UNEXPECTED_INTERNAL_ERROR


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class DependencyHealthTracker:
    """
    Tracks sanitized health, failure persistence (transient vs persistent),
    latency, and recovery transitions for one backing infrastructure dependency.
    """

    def __init__(self, dependency_name: str) -> None:
        self._name = dependency_name
        self._lock = threading.Lock()
        self.last_status: str = "unknown"
        self.healthy: Optional[bool] = None
        self.last_error_category: Optional[str] = None
        self.last_error_type: Optional[str] = None
        self.last_error_summary: Optional[str] = None
        self.consecutive_failures: int = 0
        self.total_checks: int = 0
        self.total_failures: int = 0
        self.last_checked_at: Optional[str] = None
        self.last_healthy_at: Optional[str] = None
        self.last_latency_ms: Optional[float] = None

    def _compute_persistence(self) -> str:
        if self.consecutive_failures <= 0:
            return "none"
        if self.consecutive_failures == 1 and self.last_error_category != ErrorCategory.NOT_INITIALIZED.value:
            return "transient"
        return "persistent"

    @property
    def failure_persistence(self) -> str:
        with self._lock:
            return self._compute_persistence()

    def record_success(self, *, latency_ms: Optional[float] = None) -> None:
        now = _utc_now_iso()
        rounded_latency = round(latency_ms, 2) if latency_ms is not None else None
        with self._lock:
            prior_failures = self.consecutive_failures
            self.total_checks += 1
            self.consecutive_failures = 0
            self.healthy = True
            self.last_status = "healthy"
            self.last_error_category = None
            self.last_error_type = None
            self.last_error_summary = None
            self.last_checked_at = now
            self.last_healthy_at = now
            self.last_latency_ms = rounded_latency

        if prior_failures > 0:
            logger.info(
                "Dependency %s recovered after %d consecutive failures (latency_ms=%s)",
                self._name,
                prior_failures,
                rounded_latency,
            )

    def record_failure(
        self,
        *,
        category: ErrorCategory,
        error_type: str,
        summary: str,
        latency_ms: Optional[float] = None,
        uninitialized: bool = False,
        log_failure: bool = True,
    ) -> None:
        now = _utc_now_iso()
        rounded_latency = round(latency_ms, 2) if latency_ms is not None else None
        sanitized_summary = sanitize_log_text(summary, max_length=160)
        with self._lock:
            was_healthy = self.healthy is True
            self.total_checks += 1
            self.total_failures += 1
            self.consecutive_failures += 1
            self.healthy = False
            self.last_status = "uninitialized" if uninitialized else "degraded"
            self.last_error_category = category.value
            self.last_error_type = error_type
            self.last_error_summary = sanitized_summary
            self.last_checked_at = now
            self.last_latency_ms = rounded_latency
            consecutive = self.consecutive_failures
            persistence = self._compute_persistence()

        if log_failure and (was_healthy or consecutive in (1, 2) or consecutive % 5 == 0):
            logger.warning(
                "Dependency %s check failed [category=%s persistence=%s consecutive=%d type=%s]: %s",
                self._name,
                category.value,
                persistence,
                consecutive,
                error_type,
                sanitized_summary,
            )

    def record_uninitialized(self, summary: str) -> None:
        """Record not-initialized state unless startup degradation or closed state already exists."""
        now = _utc_now_iso()
        with self._lock:
            if self.last_status in ("degraded", "closed"):
                self.total_checks += 1
                self.last_checked_at = now
                if self.last_status == "degraded":
                    self.total_failures += 1
                    self.consecutive_failures += 1
                return
        self.record_failure(
            category=ErrorCategory.NOT_INITIALIZED,
            error_type="ClientNotInitialized",
            summary=summary,
            uninitialized=True,
            log_failure=False,
        )

    def record_closed(self, *, preserve_degraded: bool = False) -> None:
        now = _utc_now_iso()
        with self._lock:
            if preserve_degraded and self.last_status == "degraded":
                return
            self.healthy = False
            self.last_status = "closed"
            self.consecutive_failures = 0
            self.last_error_category = ErrorCategory.NOT_INITIALIZED.value
            self.last_error_type = "ClientClosed"
            self.last_error_summary = f"{self._name} client closed"
            self.last_checked_at = now

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "dependency": self._name,
                "status": self.last_status,
                "healthy": self.healthy,
                "failure_persistence": self._compute_persistence(),
                "consecutive_failures": self.consecutive_failures,
                "total_checks": self.total_checks,
                "total_failures": self.total_failures,
                "last_error_category": self.last_error_category,
                "last_error_type": self.last_error_type,
                "last_error_summary": self.last_error_summary,
                "last_checked_at": self.last_checked_at,
                "last_healthy_at": self.last_healthy_at,
                "last_latency_ms": self.last_latency_ms,
            }
