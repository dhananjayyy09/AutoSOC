import asyncio
from dataclasses import dataclass
import hashlib
import logging
import re
import time
from typing import Any, Dict, Optional
import redis.asyncio as redis
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, LoopAsyncLock, classify_exception
from app.core.tenant import tenant_redis_scope_token

logger = logging.getLogger("autosoc")

DEDUP_RAW_HASH_PREFIX = "autosoc:dedup:raw_hash"
DEDUP_SOURCE_EVENT_ID_PREFIX = "autosoc:dedup:source_event_id"
ALERT_DEDUP_REDIS_PREFIX = "autosoc:dedup:alert"
RATE_LIMIT_REDIS_PREFIX = "autosoc:ratelimit"
_SHA256_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_UUID_HEX_VALUE_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


@dataclass(frozen=True)
class RedisDedupOutcome:
    """Result of an atomic Level-1 deduplication cache lookup/write."""

    checked: bool
    is_duplicate: bool
    raw_hash_duplicate: bool = False
    source_event_duplicate: bool = False
    degraded: bool = False
    reason: Optional[str] = None
    ttl_seconds: Optional[int] = None


@dataclass(frozen=True)
class RedisAlertDedupOutcome:
    """Result of a canonical `autosoc:dedup:alert:<hash>` cache lookup/write."""

    checked: bool
    hit: bool
    alert_id: Optional[str] = None
    degraded: bool = False
    reason: Optional[str] = None
    ttl_seconds: Optional[int] = None


@dataclass(frozen=True)
class RedisRateLimitOutcome:
    """Result of a bounded Redis sliding/fixed-window rate-limit check."""

    allowed: bool
    checked: bool
    remaining: int
    retry_after_seconds: int = 0
    degraded: bool = False
    reason: Optional[str] = None


def build_raw_hash_dedup_key(
    raw_hash: str, *, tenant_id: Optional[str] = None
) -> str:
    """
    Build the canonical Level-1 Redis key `autosoc:dedup:raw_hash:<sha256>`
    (or tenant-scoped `autosoc:dedup:raw_hash:t:<tenant_hash>:<sha256>`).
    Validates SHA-256 format so raw payloads or arbitrary key characters cannot leak.
    """
    if not isinstance(raw_hash, str):
        raise ValueError("raw_hash must be a SHA-256 string")
    match = _SHA256_DIGEST_RE.fullmatch(raw_hash.strip())
    if not match:
        raise ValueError("raw_hash must contain a 64-character hexadecimal SHA-256 digest")
    digest = match.group(1).lower()
    tenant_tok = tenant_redis_scope_token(tenant_id)
    if tenant_tok is not None:
        return f"{DEDUP_RAW_HASH_PREFIX}:t:{tenant_tok}:{digest}"
    return f"{DEDUP_RAW_HASH_PREFIX}:{digest}"


def build_source_event_dedup_key(
    source_type: str, source_event_id: str, *, tenant_id: Optional[str] = None
) -> str:
    """
    Build a semantically distinct Level-1 Redis key for source_event_id deduplication.
    Hashes the identifier so sensitive source fields never appear in Redis keys.
    """
    clean_source = re.sub(r"[^a-z0-9_.-]+", "_", str(source_type or "").strip().lower()).strip("_")
    if not clean_source:
        raise ValueError("source_type must be non-empty for source_event_id dedup key")
    if not isinstance(source_event_id, str) or not source_event_id.strip():
        raise ValueError("source_event_id must be a non-empty string")
    tenant_tok = tenant_redis_scope_token(tenant_id)
    id_digest = hashlib.sha256(
        f"{clean_source}:{source_event_id.strip()}".encode("utf-8")
    ).hexdigest()
    if tenant_tok is not None:
        return f"{DEDUP_SOURCE_EVENT_ID_PREFIX}:t:{tenant_tok}:{clean_source}:{id_digest}"
    return f"{DEDUP_SOURCE_EVENT_ID_PREFIX}:{clean_source}:{id_digest}"


class RedisService:
    def __init__(self):
        self.client = None
        self._diagnostics = DependencyHealthTracker("redis")
        self._lifecycle_lock = LoopAsyncLock()
        self._generation = 0

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def _close_unlocked(self) -> None:
        client = self.client
        if client is not None:
            self.client = None
            self._generation += 1
            try:
                await client.aclose()
            except Exception as exc:
                logger.warning("Error closing Redis client (%s).", type(exc).__name__)
            finally:
                self._diagnostics.record_closed()

    async def connect(self):
        async with self._lifecycle_lock.get():
            if self.client is not None:
                await self._close_unlocked()
            connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
            health_timeout = float(settings.INFRA_HEALTH_TIMEOUT_SECONDS)
            client = redis.from_url(
                settings.redis_uri,
                decode_responses=True,
                socket_connect_timeout=connect_timeout,
                socket_timeout=health_timeout,
            )
            start = time.perf_counter()
            try:
                await asyncio.wait_for(client.ping(), timeout=connect_timeout)
                self.client = client
                self._generation += 1
                self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
                logger.info("Connected to Redis successfully.")
            except asyncio.CancelledError:
                try:
                    await client.aclose()
                except Exception:
                    pass
                self.client = None
                raise
            except Exception as e:
                category = classify_exception(e)
                self._diagnostics.record_failure(
                    category=category,
                    error_type=type(e).__name__,
                    summary=str(e) or type(e).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    log_failure=False,
                )
                logger.error(
                    "Failed to connect to Redis [category=%s type=%s].",
                    category.value,
                    type(e).__name__,
                )
                try:
                    await client.aclose()
                except Exception:
                    pass
                self.client = None

    async def close(self):
        async with self._lifecycle_lock.get():
            await self._close_unlocked()

    async def check_health(self) -> bool:
        client = self.client
        gen = self._generation
        if not client:
            self._diagnostics.record_uninitialized("Redis client is not initialized")
            return False
        start = time.perf_counter()
        try:
            ok = bool(
                await asyncio.wait_for(
                    client.ping(),
                    timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
                )
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            if self._generation != gen or self.client is not client:
                return False
            if ok:
                self._diagnostics.record_success(latency_ms=latency_ms)
            else:
                self._diagnostics.record_failure(
                    category=ErrorCategory.DEPENDENCY_CONNECTION_ERROR,
                    error_type="PingReturnedFalse",
                    summary="Redis ping returned False",
                    latency_ms=latency_ms,
                )
            return ok
        except Exception as exc:
            if self._generation == gen and self.client is client:
                self._diagnostics.record_failure(
                    category=classify_exception(exc),
                    error_type=type(exc).__name__,
                    summary=str(exc) or type(exc).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )
            return False

    async def _atomic_mark_key(
        self,
        key: str,
        *,
        ttl_seconds: int,
        timeout_seconds: float,
    ) -> tuple[bool, bool, Optional[str]]:
        """
        Atomically set `key` with `EX=ttl_seconds` and `NX=True`.
        Returns `(checked, already_existed, failure_reason)`.
        """
        client = self.client
        if client is None:
            self._diagnostics.record_uninitialized("Redis client is not initialized")
            return False, False, "redis_uninitialized"

        start = time.perf_counter()
        try:
            created = await asyncio.wait_for(
                client.set(key, "1", ex=ttl_seconds, nx=True),
                timeout=timeout_seconds,
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            self._diagnostics.record_success(latency_ms=latency_ms)
            # SET NX returns True on first insertion, None/False when key already exists
            already_existed = not bool(created)
            return True, already_existed, None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            category = classify_exception(exc)
            latency_ms = (time.perf_counter() - start) * 1000.0
            self._diagnostics.record_failure(
                category=category,
                error_type=type(exc).__name__,
                summary=type(exc).__name__,
                latency_ms=latency_ms,
                log_failure=False,
            )
            logger.warning(
                "Redis Level-1 dedup operation failed; falling back to PostgreSQL [category=%s type=%s].",
                category.value,
                type(exc).__name__,
            )
            return False, False, category.value

    async def check_and_record_raw_hash(
        self,
        raw_hash: str,
        *,
        tenant_id: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
    ) -> RedisDedupOutcome:
        """
        Atomically check whether `raw_hash` was seen in the Redis Level-1 window
        and record it cleanly with bounded TTL. Never raises on Redis outage.
        """
        if not settings.DEDUP_REDIS_ENABLED:
            return RedisDedupOutcome(
                checked=False,
                is_duplicate=False,
                degraded=False,
                reason="redis_dedup_disabled",
            )
        effective_ttl = max(
            1,
            int(ttl_seconds if ttl_seconds is not None else settings.DEDUP_CACHE_TTL_SECONDS),
        )
        effective_timeout = max(
            0.05,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.DEDUP_REDIS_OP_TIMEOUT_SECONDS
            ),
        )
        try:
            key = build_raw_hash_dedup_key(raw_hash, tenant_id=tenant_id)
        except ValueError:
            return RedisDedupOutcome(
                checked=False,
                is_duplicate=False,
                degraded=True,
                reason="invalid_raw_hash",
            )

        checked, existed, reason = await self._atomic_mark_key(
            key,
            ttl_seconds=effective_ttl,
            timeout_seconds=effective_timeout,
        )
        return RedisDedupOutcome(
            checked=checked,
            is_duplicate=bool(checked and existed),
            raw_hash_duplicate=bool(checked and existed),
            source_event_duplicate=False,
            degraded=not checked,
            reason=reason,
            ttl_seconds=effective_ttl,
        )

    async def check_and_record_source_event_id(
        self,
        source_type: str,
        source_event_id: str,
        *,
        tenant_id: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
    ) -> RedisDedupOutcome:
        """
        Atomically check and record an optional `source_event_id` in its own
        semantically distinct Redis Level-1 namespace without colliding with raw_hash.
        """
        if not settings.DEDUP_REDIS_ENABLED:
            return RedisDedupOutcome(
                checked=False,
                is_duplicate=False,
                degraded=False,
                reason="redis_dedup_disabled",
            )
        effective_ttl = max(
            1,
            int(ttl_seconds if ttl_seconds is not None else settings.DEDUP_CACHE_TTL_SECONDS),
        )
        effective_timeout = max(
            0.05,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.DEDUP_REDIS_OP_TIMEOUT_SECONDS
            ),
        )
        try:
            key = build_source_event_dedup_key(
                source_type, source_event_id, tenant_id=tenant_id
            )
        except ValueError:
            return RedisDedupOutcome(
                checked=False,
                is_duplicate=False,
                degraded=False,
                reason="invalid_source_event_id",
            )

        checked, existed, reason = await self._atomic_mark_key(
            key,
            ttl_seconds=effective_ttl,
            timeout_seconds=effective_timeout,
        )
        return RedisDedupOutcome(
            checked=checked,
            is_duplicate=bool(checked and existed),
            raw_hash_duplicate=False,
            source_event_duplicate=bool(checked and existed),
            degraded=not checked,
            reason=reason,
            ttl_seconds=effective_ttl,
        )

    async def check_and_record_dedup(
        self,
        *,
        raw_hash: str,
        source_type: Optional[str] = None,
        source_event_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
    ) -> RedisDedupOutcome:
        """
        Atomically check Level-1 `raw_hash` dedup and optional `source_event_id`
        dedup across distinct keys, failing open cleanly if Redis is unavailable.
        """
        raw_res = await self.check_and_record_raw_hash(
            raw_hash,
            tenant_id=tenant_id,
            ttl_seconds=ttl_seconds,
            timeout_seconds=timeout_seconds,
        )
        src_dup = False
        src_checked = True
        src_reason: Optional[str] = None
        if source_type and isinstance(source_event_id, str) and source_event_id.strip():
            src_res = await self.check_and_record_source_event_id(
                source_type,
                source_event_id,
                tenant_id=tenant_id,
                ttl_seconds=ttl_seconds,
                timeout_seconds=timeout_seconds,
            )
            src_checked = src_res.checked
            src_dup = src_res.source_event_duplicate
            src_reason = src_res.reason

        checked_any = raw_res.checked or (
            bool(source_event_id and source_event_id.strip()) and src_checked
        )
        degraded = raw_res.degraded or not src_checked
        return RedisDedupOutcome(
            checked=checked_any,
            is_duplicate=bool(raw_res.raw_hash_duplicate or src_dup),
            raw_hash_duplicate=raw_res.raw_hash_duplicate,
            source_event_duplicate=src_dup,
            degraded=degraded,
            reason=raw_res.reason or src_reason,
            ttl_seconds=raw_res.ttl_seconds,
        )

    async def get_alert_dedup_mapping(
        self,
        dedup_hash: str,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> RedisAlertDedupOutcome:
        """
        Look up `autosoc:dedup:alert:<hash>` -> `alert_id` in Redis without
        ever raising on Redis outage or corrupt cache values (fails open to PostgreSQL).
        """
        if not settings.DEDUP_REDIS_ENABLED:
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=False, reason="redis_dedup_disabled"
            )
        if not isinstance(dedup_hash, str):
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=True, reason="invalid_dedup_hash"
            )
        match = _SHA256_DIGEST_RE.fullmatch(dedup_hash.strip())
        if not match:
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=True, reason="invalid_dedup_hash"
            )
        key = f"{ALERT_DEDUP_REDIS_PREFIX}:{match.group(1).lower()}"
        client = self.client
        if client is None:
            self._diagnostics.record_uninitialized("Redis client is not initialized")
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=True, reason="redis_uninitialized"
            )
        effective_timeout = max(
            0.05,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.DEDUP_REDIS_OP_TIMEOUT_SECONDS
            ),
        )
        start = time.perf_counter()
        try:
            raw_val = await asyncio.wait_for(
                client.get(key), timeout=effective_timeout
            )
            self._diagnostics.record_success(
                latency_ms=(time.perf_counter() - start) * 1000.0
            )
            if raw_val is None:
                return RedisAlertDedupOutcome(checked=True, hit=False)
            cleaned_id = str(raw_val).strip().lower()
            if not _UUID_HEX_VALUE_RE.fullmatch(cleaned_id):
                return RedisAlertDedupOutcome(
                    checked=True, hit=False, degraded=True, reason="invalid_cached_alert_id"
                )
            return RedisAlertDedupOutcome(checked=True, hit=True, alert_id=cleaned_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            category = classify_exception(exc)
            self._diagnostics.record_failure(
                category=category,
                error_type=type(exc).__name__,
                summary=type(exc).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                log_failure=False,
            )
            logger.warning(
                "Redis alert dedup lookup failed; relying on PostgreSQL [category=%s type=%s].",
                category.value,
                type(exc).__name__,
            )
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=True, reason=category.value
            )

    async def set_alert_dedup_mapping(
        self,
        dedup_hash: str,
        alert_id: str,
        *,
        ttl_seconds: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
        nx: bool = False,
    ) -> RedisAlertDedupOutcome:
        """
        Store `autosoc:dedup:alert:<hash>` -> `alert_id` with bounded TTL matching
        `dedup_window_seconds`. Fails open cleanly without impacting DB durability.
        """
        if not settings.DEDUP_REDIS_ENABLED:
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=False, reason="redis_dedup_disabled"
            )
        match = (
            _SHA256_DIGEST_RE.fullmatch(dedup_hash.strip())
            if isinstance(dedup_hash, str)
            else None
        )
        if not match or not isinstance(alert_id, str) or not _UUID_HEX_VALUE_RE.fullmatch(alert_id.strip()):
            return RedisAlertDedupOutcome(
                checked=False, hit=False, degraded=True, reason="invalid_dedup_mapping"
            )
        key = f"{ALERT_DEDUP_REDIS_PREFIX}:{match.group(1).lower()}"
        clean_alert_id = alert_id.strip().lower()
        effective_ttl = max(
            1,
            min(
                86_400,
                int(ttl_seconds if ttl_seconds is not None else settings.ALERT_DEDUP_WINDOW_SECONDS),
            ),
        )
        client = self.client
        if client is None:
            self._diagnostics.record_uninitialized("Redis client is not initialized")
            return RedisAlertDedupOutcome(
                checked=False,
                hit=False,
                degraded=True,
                reason="redis_uninitialized",
                ttl_seconds=effective_ttl,
            )
        effective_timeout = max(
            0.05,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.DEDUP_REDIS_OP_TIMEOUT_SECONDS
            ),
        )
        start = time.perf_counter()
        try:
            res = await asyncio.wait_for(
                client.set(key, clean_alert_id, ex=effective_ttl, nx=nx),
                timeout=effective_timeout,
            )
            self._diagnostics.record_success(
                latency_ms=(time.perf_counter() - start) * 1000.0
            )
            return RedisAlertDedupOutcome(
                checked=True,
                hit=(nx and not bool(res)),
                alert_id=clean_alert_id,
                ttl_seconds=effective_ttl,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            category = classify_exception(exc)
            self._diagnostics.record_failure(
                category=category,
                error_type=type(exc).__name__,
                summary=type(exc).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                log_failure=False,
            )
            logger.warning(
                "Redis alert dedup cache write failed cleanly [category=%s type=%s].",
                category.value,
                type(exc).__name__,
            )
            return RedisAlertDedupOutcome(
                checked=False,
                hit=False,
                degraded=True,
                reason=category.value,
                ttl_seconds=effective_ttl,
            )

    async def check_rate_limit(
        self,
        scope_key: str,
        *,
        limit: int,
        window_seconds: int = 60,
        timeout_seconds: Optional[float] = None,
    ) -> RedisRateLimitOutcome:
        """
        Fixed-window atomic Redis counter for API rate limiting (`REQ-RATE-002/004`).
        Fails open gracefully when Redis is unavailable without crashing handlers.
        """
        safe_limit = max(1, int(limit))
        safe_window = max(1, int(window_seconds))
        client = self.client
        if client is None:
            return RedisRateLimitOutcome(
                allowed=True,
                checked=False,
                remaining=safe_limit,
                degraded=True,
                reason="redis_uninitialized",
            )
        digest = hashlib.sha256(str(scope_key).encode("utf-8")).hexdigest()[:32]
        bucket = int(time.time() // safe_window)
        redis_key = f"{RATE_LIMIT_REDIS_PREFIX}:{digest}:{bucket}"
        effective_timeout = max(
            0.05,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.DEDUP_REDIS_OP_TIMEOUT_SECONDS
            ),
        )
        start = time.perf_counter()
        try:
            count = await asyncio.wait_for(
                client.incr(redis_key), timeout=effective_timeout
            )
            if int(count) == 1:
                await asyncio.wait_for(
                    client.expire(redis_key, safe_window + 5),
                    timeout=effective_timeout,
                )
            self._diagnostics.record_success(
                latency_ms=(time.perf_counter() - start) * 1000.0
            )
            current = int(count)
            remaining = max(0, safe_limit - current)
            if current > safe_limit:
                retry_after = max(1, safe_window - (int(time.time()) % safe_window))
                return RedisRateLimitOutcome(
                    allowed=False,
                    checked=True,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )
            return RedisRateLimitOutcome(
                allowed=True, checked=True, remaining=remaining
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            category = classify_exception(exc)
            self._diagnostics.record_failure(
                category=category,
                error_type=type(exc).__name__,
                summary=type(exc).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                log_failure=False,
            )
            return RedisRateLimitOutcome(
                allowed=True,
                checked=False,
                remaining=safe_limit,
                degraded=True,
                reason=category.value,
            )

redis_service = RedisService()
