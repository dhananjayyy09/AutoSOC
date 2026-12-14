"""
AutoSOC - Kafka Runtime Ingestion & Dead-Letter Routing Bridge (Day 34)

Consumes raw telemetry envelopes from `autosoc.raw.*` topics using manual
offset commits (`enable.auto.commit=False`), validates and persists events into
PostgreSQL via IngestionService + NormalizationService, and routes failures cleanly
to exact `autosoc.errors.*` or `autosoc.unsupported` topics per `kafka_contract.py`.

Key guarantees:
  - Offsets are NEVER committed before durable PostgreSQL persistence or confirmed DLQ publish.
  - Duplicate `ingestion_id` redeliveries commit idempotently without DLQ spam.
  - Transient PostgreSQL failures retry boundedly before routing to retryable DLQ.
  - Terminal schema/parse/validation/unsupported defects route without retries.
  - Background runtime startup never blocks FastAPI HTTP readiness or breaks `/ingest`.
  - Raw payloads and credentials are never emitted to application logs.
"""

import asyncio
from dataclasses import dataclass
import inspect
import json
import logging
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.diagnostics import LoopAsyncLock, classify_exception
from app.core.logging import normalize_correlation_id, sanitize_log_text
from app.core.tenant import normalize_tenant_id, resolve_trusted_sensor_tenant
from app.db.session import AsyncSessionLocal
from app.events.ingestion_service import IngestionService, IngestionValidationFailedError
from app.events.kafka_contract import (
    DeadLetterEventContract,
    KafkaTopic,
    PipelineFailureStage,
    resolve_failure_route,
)
from app.events.normalization_service import NormalizationService
from app.events.protocols import NormalizedEventDetectionHookProtocol
from app.events.repository import DuplicateIngestionIdError, EventPersistenceError
from app.events.schemas import NormalizationStatusEnum
from app.events.validation import SemanticEventValidator, ValidationErrorCategory, compute_raw_hash
from app.services.kafka_client import KafkaPublishError, KafkaService, kafka_service

logger = logging.getLogger("autosoc")

RAW_INGESTION_TOPICS: tuple[str, ...] = (
    KafkaTopic.RAW_SYSMON.value,
    KafkaTopic.RAW_ZEEK.value,
    KafkaTopic.RAW_SURICATA.value,
    KafkaTopic.RAW_AUTH.value,
)


@dataclass(frozen=True)
class KafkaMessageProcessOutcome:
    """Deterministic processing and offset-commit outcome for one Kafka message."""

    outcome: str  # "persisted", "duplicate_idempotent", "dlq_routed", "failed_no_commit"
    committed: bool
    dlq_topic: Optional[str] = None
    ingestion_id: Optional[str] = None
    event_id: Optional[str] = None
    normalization_status: Optional[str] = None
    attempts: int = 1


def _decode_header_value(raw_headers: Any, target_name: str) -> Optional[str]:
    if not raw_headers:
        return None
    target_lower = target_name.lower()
    items = raw_headers.items() if isinstance(raw_headers, dict) else raw_headers
    try:
        for key, val in items:
            key_str = key.decode("utf-8", errors="ignore") if isinstance(key, bytes) else str(key)
            if key_str.lower() == target_lower and val is not None:
                return val.decode("utf-8", errors="replace") if isinstance(val, bytes) else str(val)
    except Exception:
        return None
    return None


def _is_parse_failure_message(messages: Sequence[str]) -> bool:
    for msg in messages:
        lower = str(msg or "").lower()
        if any(
            tok in lower
            for tok in (
                "source parsing failed",
                "failed to parse",
                "malformed",
                "syntax",
                "unparseable",
                "zeek tsv",
                ".log tsv payload",
                "zeek json payload",
                "zeek payload must be",
                "zeek payload field",
                "zeek payload contains conflicting",
                "suricata eve json payload",
                "invalid sysmon xml",
                "sysmon xml",
                "windows eventlog xml",
                "xml root element must be",
                "xml missing required",
                "unsupported auth syslog",
                "unsupported or ambiguous",
                "incomplete sudo auth syslog",
                "suricata payload must be",
                "must not contain nul bytes",
                "raw_payload must be a non-empty string",
            )
        ):
            return True
    return False


def _classify_stage1_errors(errors: Sequence[Dict[str, str]]) -> tuple[PipelineFailureStage, str, str]:
    types = [str(e.get("type", "")).strip() for e in errors]
    fields = [str(e.get("field", "")).strip() for e in errors]
    messages = [str(e.get("message", "")).strip() for e in errors]

    if ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE.value in types:
        return (
            PipelineFailureStage.UNSUPPORTED,
            ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE.value,
            messages[0] if messages else "Unsupported telemetry source_type",
        )

    all_raw_parse_malformed = bool(errors) and all(
        t == ValidationErrorCategory.MALFORMED_PAYLOAD.value
        and f in ("raw_payload", "body -> raw_payload")
        and "must be a non-empty string" not in m.lower()
        for t, f, m in zip(types, fields, messages)
    )
    if all_raw_parse_malformed:
        return (
            PipelineFailureStage.PARSE,
            ValidationErrorCategory.MALFORMED_PAYLOAD.value,
            messages[0] if messages else "Malformed raw_payload content",
        )

    return (
        PipelineFailureStage.INGESTION,
        types[0] if types and types[0] else ValidationErrorCategory.INVALID_SCHEMA_TYPE.value,
        messages[0] if messages else "Ingestion envelope validation failed",
    )


class KafkaIngestionBridge:
    """
    Lifecycle-managed runtime bridge connecting `autosoc.raw.*` Kafka topics
    into `IngestionService` and `NormalizationService` with durable manual offset
    commits and dead-letter routing (`kafka_contract.py`).
    """

    def __init__(
        self,
        *,
        kafka: Optional[KafkaService] = None,
        ingestion_service: Optional[IngestionService] = None,
        normalization_service: Optional[NormalizationService] = None,
        detection_hook: Optional[NormalizedEventDetectionHookProtocol] = None,
        session_factory: Optional[Callable[[], Any]] = None,
        max_retries: Optional[int] = None,
        retry_base_delay_seconds: Optional[float] = None,
        retry_max_delay_seconds: Optional[float] = None,
        sensor_tenant_map: Optional[Mapping[str, str]] = None,
        require_trusted_sensor_tenant: bool = False,
    ) -> None:
        self._kafka = kafka if kafka is not None else kafka_service
        self._ingestion_service = ingestion_service if ingestion_service is not None else IngestionService()
        self._normalization_service = (
            normalization_service
            if normalization_service is not None
            else NormalizationService(validator=SemanticEventValidator.from_settings(settings))
        )
        self._detection_hook = detection_hook
        self._session_factory = session_factory if session_factory is not None else AsyncSessionLocal
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._retry_max_delay = retry_max_delay_seconds
        self._sensor_tenant_map = (
            {str(k): normalize_tenant_id(v, allow_none=False) or "" for k, v in sensor_tenant_map.items()}
            if sensor_tenant_map is not None
            else None
        )
        self._require_trusted_sensor_tenant = bool(require_trusted_sensor_tenant)

        self._lifecycle_lock = LoopAsyncLock()
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._consumer: Optional[Any] = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def set_detection_hook(
        self, detection_hook: Optional[NormalizedEventDetectionHookProtocol]
    ) -> None:
        """Explicitly attach or clear the runtime normalized-event detection hook."""
        self._detection_hook = detection_hook

    def refresh_runtime_detection_hook(
        self, settings_obj: Optional[Any] = None
    ) -> Optional[NormalizedEventDetectionHookProtocol]:
        """Resolve and apply the configured guarded Sigma detection hook safely."""
        from app.detection.sigma_factory import resolve_safe_runtime_detection_hook

        hook = resolve_safe_runtime_detection_hook(settings_obj)
        self._detection_hook = hook
        return hook

    async def _commit_message(self, consumer: Optional[Any], message: Any) -> bool:
        if consumer is None:
            return True
        try:
            await asyncio.wait_for(
                asyncio.to_thread(consumer.commit, message=message, asynchronous=False),
                timeout=max(1.0, float(settings.KAFKA_PRODUCER_FLUSH_TIMEOUT_SECONDS)),
            )
            return True
        except Exception as exc:
            logger.error(
                "Kafka manual offset commit failed [type=%s].",
                type(exc).__name__,
            )
            return False

    async def _route_and_commit_dlq(
        self,
        consumer: Optional[Any],
        message: Any,
        *,
        stage: PipelineFailureStage,
        error_category: str,
        error_summary: str,
        raw_payload: str,
        raw_hash: Optional[str],
        source_type: Optional[str],
        sensor_id: Optional[str],
        ingestion_id: Optional[str],
        ingest_time: Optional[str],
        correlation_id: Optional[str],
        source_topic: Optional[str],
        attempt: int,
        retryable: bool,
    ) -> KafkaMessageProcessOutcome:
        contract: DeadLetterEventContract = resolve_failure_route(
            stage=stage,
            error_category=error_category,
            error_summary=error_summary,
            raw_payload=raw_payload,
            raw_hash=raw_hash,
            source_type=source_type,
            sensor_id=sensor_id,
            ingestion_id=ingestion_id,
            ingest_time=ingest_time,
            correlation_id=correlation_id,
            source_topic=source_topic,
            attempt=attempt,
            retryable=retryable,
        )
        try:
            await self._kafka.publish_dead_letter(contract)
        except (KafkaPublishError, Exception) as exc:
            logger.error(
                "Kafka DLQ publish failed for target_topic=%s ingestion_id=%s [type=%s]; offset NOT committed.",
                contract.target_topic.value,
                sanitize_log_text(ingestion_id or "-", max_length=64),
                type(exc).__name__,
            )
            return KafkaMessageProcessOutcome(
                outcome="failed_no_commit",
                committed=False,
                dlq_topic=contract.target_topic.value,
                ingestion_id=ingestion_id,
                attempts=attempt,
            )

        committed = await self._commit_message(consumer, message)
        return KafkaMessageProcessOutcome(
            outcome="dlq_routed" if committed else "failed_no_commit",
            committed=committed,
            dlq_topic=contract.target_topic.value,
            ingestion_id=ingestion_id,
            attempts=attempt,
        )

    async def process_message(
        self,
        message: Any,
        *,
        consumer: Optional[Any] = None,
    ) -> KafkaMessageProcessOutcome:
        """
        Process one consumed Kafka message end-to-end with manual offset commit
        strictly AFTER durable PostgreSQL storage or DLQ confirmation.
        """
        source_topic = message.topic() if hasattr(message, "topic") else None
        raw_value = message.value() if hasattr(message, "value") else None
        raw_headers = message.headers() if hasattr(message, "headers") else None
        header_cid = (
            _decode_header_value(raw_headers, "X-Request-ID")
            or _decode_header_value(raw_headers, "correlation_id")
        )

        # 1. Decode message bytes cleanly
        if raw_value is None:
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.INGESTION,
                error_category="malformed_payload",
                error_summary="Empty or null Kafka message payload",
                raw_payload="",
                raw_hash=compute_raw_hash(""),
                source_type=None,
                sensor_id=None,
                ingestion_id=None,
                ingest_time=None,
                correlation_id=header_cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        if isinstance(raw_value, bytes):
            try:
                decoded_text = raw_value.decode("utf-8")
            except UnicodeDecodeError:
                lossy_text = raw_value.decode("utf-8", errors="replace")
                return await self._route_and_commit_dlq(
                    consumer,
                    message,
                    stage=PipelineFailureStage.INGESTION,
                    error_category="malformed_payload",
                    error_summary="Kafka message bytes are not valid UTF-8",
                    raw_payload=lossy_text,
                    raw_hash=compute_raw_hash(lossy_text),
                    source_type=None,
                    sensor_id=None,
                    ingestion_id=None,
                    ingest_time=None,
                    correlation_id=header_cid,
                    source_topic=source_topic,
                    attempt=1,
                    retryable=False,
                )
        elif isinstance(raw_value, str):
            decoded_text = raw_value
        else:
            decoded_text = json.dumps(raw_value, ensure_ascii=False)

        try:
            payload = json.loads(decoded_text)
        except Exception:
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.INGESTION,
                error_category="malformed_json",
                error_summary="Kafka message value is not valid JSON",
                raw_payload=decoded_text,
                raw_hash=compute_raw_hash(decoded_text),
                source_type=None,
                sensor_id=None,
                ingestion_id=None,
                ingest_time=None,
                correlation_id=header_cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        if not isinstance(payload, dict):
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.INGESTION,
                error_category="invalid_schema_type",
                error_summary="Kafka message JSON root must be an object",
                raw_payload=decoded_text,
                raw_hash=compute_raw_hash(decoded_text),
                source_type=None,
                sensor_id=None,
                ingestion_id=None,
                ingest_time=None,
                correlation_id=header_cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        # Extract correlation & envelope hints safely without trusting unvalidated input
        cid = normalize_correlation_id(
            header_cid or (payload.get("correlation_id") if isinstance(payload.get("correlation_id"), str) else None)
        )
        hint_ingestion_id = payload.get("ingestion_id") if isinstance(payload.get("ingestion_id"), str) else None
        hint_source_type = payload.get("source_type") if isinstance(payload.get("source_type"), str) else None
        hint_sensor_id = payload.get("sensor_id") if isinstance(payload.get("sensor_id"), str) else None
        hint_ingest_time = payload.get("ingest_time") if isinstance(payload.get("ingest_time"), str) else None
        hint_raw_payload = payload.get("raw_payload") if isinstance(payload.get("raw_payload"), str) else decoded_text
        hint_raw_hash = (
            payload.get("raw_hash")
            if isinstance(payload.get("raw_hash"), str) and payload["raw_hash"].startswith("sha256:")
            else compute_raw_hash(hint_raw_payload)
        )

        # 2. Validate envelope contract before PostgreSQL writes
        try:
            validation_result = self._ingestion_service.validate_envelope_payload(payload)
        except IngestionValidationFailedError as exc:
            stage, err_cat, err_msg = _classify_stage1_errors(exc.errors)
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=stage,
                error_category=err_cat,
                error_summary=err_msg,
                raw_payload=hint_raw_payload,
                raw_hash=hint_raw_hash,
                source_type=hint_source_type,
                sensor_id=hint_sensor_id,
                ingestion_id=hint_ingestion_id,
                ingest_time=hint_ingest_time,
                correlation_id=cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        assert validation_result.envelope is not None
        env = validation_result.envelope

        # Never trust Kafka headers (`X-Tenant-Id`, etc.) for tenant identity;
        # derive strictly from trusted configured sensor-to-tenant contract.
        effective_sensor_map = (
            self._sensor_tenant_map
            if self._sensor_tenant_map is not None
            else settings.get_kafka_sensor_tenant_map()
        )
        trusted_tenant = resolve_trusted_sensor_tenant(
            env.sensor_id, effective_sensor_map
        )
        if self._require_trusted_sensor_tenant and trusted_tenant is None:
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.INGESTION,
                error_category="untrusted_tenant_boundary",
                error_summary="Untrusted or unmapped Kafka sensor_id rejected before persistence",
                raw_payload=env.raw_payload,
                raw_hash=env.raw_hash,
                source_type=env.source_type.value,
                sensor_id=env.sensor_id,
                ingestion_id=env.ingestion_id,
                ingest_time=env.ingest_time,
                correlation_id=cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        # 3. Persist raw + normalize with bounded retries on transient infra failures
        max_retries = (
            self._max_retries
            if self._max_retries is not None
            else int(settings.KAFKA_CONSUMER_MAX_RETRIES)
        )
        base_delay = (
            self._retry_base_delay
            if self._retry_base_delay is not None
            else float(settings.KAFKA_CONSUMER_RETRY_BASE_DELAY_SECONDS)
        )
        max_delay = (
            self._retry_max_delay
            if self._retry_max_delay is not None
            else float(settings.KAFKA_CONSUMER_RETRY_MAX_DELAY_SECONDS)
        )

        last_exc: Optional[Exception] = None
        raw_record = None
        norm_record = None
        total_attempts = max(1, max_retries + 1)

        for attempt in range(1, total_attempts + 1):
            try:
                async with self._session_factory() as session:
                    assert isinstance(session, AsyncSession) or hasattr(session, "commit")
                    persist_fn = self._ingestion_service.persist_raw_receipt
                    if "tenant_id" in inspect.signature(persist_fn).parameters:
                        raw_record = await persist_fn(
                            session, validation_result, tenant_id=trusted_tenant
                        )
                    else:
                        raw_record = await persist_fn(session, validation_result)
                    norm_fn = self._normalization_service.normalize_and_persist
                    if "tenant_id" in inspect.signature(norm_fn).parameters:
                        norm_record = await norm_fn(
                            session, raw_record, tenant_id=trusted_tenant
                        )
                    else:
                        norm_record = await norm_fn(session, raw_record)
                last_exc = None
                break
            except DuplicateIngestionIdError:
                # Safe at-least-once replay: delivery already durably persisted in PostgreSQL
                logger.info(
                    "Kafka replayed already-persisted ingestion_id=%s; committing offset idempotently.",
                    env.ingestion_id,
                )
                committed = await self._commit_message(consumer, message)
                return KafkaMessageProcessOutcome(
                    outcome="duplicate_idempotent" if committed else "failed_no_commit",
                    committed=committed,
                    ingestion_id=env.ingestion_id,
                    attempts=attempt,
                )
            except (EventPersistenceError, asyncio.TimeoutError, OSError) as exc:
                last_exc = exc
                logger.warning(
                    "Transient persistence failure for Kafka message ingestion_id=%s attempt=%d/%d [type=%s].",
                    env.ingestion_id,
                    attempt,
                    total_attempts,
                    type(exc).__name__,
                )
                if attempt < total_attempts:
                    delay = min(max_delay, base_delay * (2 ** (attempt - 1)))
                    if delay > 0:
                        await asyncio.sleep(delay)
            except Exception as exc:
                last_exc = exc
                logger.error(
                    "Unexpected error processing Kafka message ingestion_id=%s [type=%s].",
                    env.ingestion_id,
                    type(exc).__name__,
                )
                return await self._route_and_commit_dlq(
                    consumer,
                    message,
                    stage=PipelineFailureStage.INGESTION,
                    error_category=classify_exception(exc).value,
                    error_summary=f"Terminal ingestion failure: {type(exc).__name__}",
                    raw_payload=env.raw_payload,
                    raw_hash=env.raw_hash,
                    source_type=env.source_type.value,
                    sensor_id=env.sensor_id,
                    ingestion_id=env.ingestion_id,
                    ingest_time=env.ingest_time,
                    correlation_id=cid,
                    source_topic=source_topic,
                    attempt=attempt,
                    retryable=False,
                )

        if last_exc is not None or raw_record is None or norm_record is None:
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.INGESTION,
                error_category=classify_exception(last_exc).value if last_exc else "persistence_error",
                error_summary=(
                    f"Persistence retry budget exhausted ({type(last_exc).__name__})"
                    if last_exc
                    else "Persistence retry budget exhausted"
                ),
                raw_payload=env.raw_payload,
                raw_hash=env.raw_hash,
                source_type=env.source_type.value,
                sensor_id=env.sensor_id,
                ingestion_id=env.ingestion_id,
                ingest_time=env.ingest_time,
                correlation_id=cid,
                source_topic=source_topic,
                attempt=total_attempts,
                retryable=True,
            )

        # 4. Inspect normalization disposition: unsupported/failed route to DLQ; accepted commits
        norm_status_raw = norm_record.normalization_status
        norm_status = str(norm_status_raw or "").lower()
        norm_event_id = norm_record.event_id
        if norm_status == NormalizationStatusEnum.UNSUPPORTED.value:
            err_msg = (
                norm_record.normalization_errors[0]
                if norm_record.normalization_errors
                else "Unsupported event format"
            )
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=PipelineFailureStage.UNSUPPORTED,
                error_category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE.value,
                error_summary=err_msg,
                raw_payload=env.raw_payload,
                raw_hash=env.raw_hash,
                source_type=env.source_type.value,
                sensor_id=env.sensor_id,
                ingestion_id=env.ingestion_id,
                ingest_time=env.ingest_time,
                correlation_id=cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        if norm_status == NormalizationStatusEnum.FAILED.value:
            errors = list(norm_record.normalization_errors or [])
            stage = (
                PipelineFailureStage.PARSE
                if _is_parse_failure_message(errors)
                else PipelineFailureStage.VALIDATION
            )
            err_cat = (
                ValidationErrorCategory.MALFORMED_PAYLOAD.value
                if stage == PipelineFailureStage.PARSE
                else ValidationErrorCategory.INVALID_SCHEMA_TYPE.value
            )
            return await self._route_and_commit_dlq(
                consumer,
                message,
                stage=stage,
                error_category=err_cat,
                error_summary=errors[0] if errors else "Normalization failed",
                raw_payload=env.raw_payload,
                raw_hash=env.raw_hash,
                source_type=env.source_type.value,
                sensor_id=env.sensor_id,
                ingestion_id=env.ingestion_id,
                ingest_time=env.ingest_time,
                correlation_id=cid,
                source_topic=source_topic,
                attempt=1,
                retryable=False,
            )

        if (
            self._detection_hook is not None
            and norm_event_id is not None
            and norm_status
            in (
                NormalizationStatusEnum.NORMALIZED.value,
                NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value,
            )
        ):
            try:
                async with self._session_factory() as hook_session:
                    try:
                        await self._detection_hook.process_normalized_event(
                            hook_session, norm_record
                        )
                    except Exception:
                        rollback_fn = getattr(hook_session, "rollback", None)
                        if callable(rollback_fn):
                            try:
                                rb_res = rollback_fn()
                                if inspect.isawaitable(rb_res):
                                    await rb_res
                            except Exception:
                                pass
                        raise
            except Exception as exc:
                logger.warning(
                    "Post-normalization detection hook failed for ingestion_id=%s event_id=%s [type=%s].",
                    env.ingestion_id,
                    norm_event_id,
                    type(exc).__name__,
                )

        committed = await self._commit_message(consumer, message)
        return KafkaMessageProcessOutcome(
            outcome="persisted" if committed else "failed_no_commit",
            committed=committed,
            ingestion_id=env.ingestion_id,
            event_id=norm_event_id,
            normalization_status=norm_status_raw,
            attempts=1,
        )

    async def poll_once(
        self,
        consumer: Any,
        *,
        poll_timeout_seconds: Optional[float] = None,
    ) -> Optional[KafkaMessageProcessOutcome]:
        """Poll a single Kafka message off the loop and process it if available."""
        poll_timeout = max(
            0.05,
            float(
                poll_timeout_seconds
                if poll_timeout_seconds is not None
                else settings.KAFKA_CONSUMER_POLL_TIMEOUT_SECONDS
            ),
        )
        msg = await asyncio.to_thread(consumer.poll, poll_timeout)
        if msg is None:
            return None
        err_fn = getattr(msg, "error", None)
        msg_err = err_fn() if callable(err_fn) else None
        if msg_err is not None:
            err_code_fn = getattr(msg_err, "code", None)
            err_code = err_code_fn() if callable(err_code_fn) else None
            # Partition EOF (-191) is normal polling idle state
            if err_code != -191:
                logger.warning("Kafka consumer received poll error (%s).", type(msg_err).__name__)
            return None
        return await self.process_message(msg, consumer=consumer)

    async def _run_loop(self, stop_event: asyncio.Event) -> None:
        # Yield briefly so synchronous app open/close test cycles do not block on broker join
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=0.05)
            return
        except asyncio.TimeoutError:
            pass

        if self._kafka.admin is None:
            logger.info("Kafka broker unavailable at startup; runtime consumer idle (HTTP /ingest unaffected).")
            return

        consumer = None
        try:
            await self._kafka.ensure_topics([t.value for t in KafkaTopic])
            consumer = await asyncio.to_thread(self._kafka.create_consumer)
            self._consumer = consumer
            await asyncio.to_thread(consumer.subscribe, list(RAW_INGESTION_TOPICS))
            logger.info(
                "Kafka runtime ingestion consumer started for topics=%s group=%s.",
                ",".join(RAW_INGESTION_TOPICS),
                settings.KAFKA_CONSUMER_GROUP_ID,
            )
            while not stop_event.is_set():
                try:
                    await self.poll_once(consumer)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "Kafka consumer loop iteration error (%s); backing off.",
                        type(exc).__name__,
                    )
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=0.5)
                    except asyncio.TimeoutError:
                        pass
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Kafka consumer runtime terminated cleanly after error (%s).",
                type(exc).__name__,
            )
        finally:
            if consumer is not None:
                self._consumer = None
                try:
                    await asyncio.wait_for(asyncio.to_thread(consumer.close), timeout=3.0)
                except Exception as exc:
                    logger.warning("Error closing Kafka consumer (%s).", type(exc).__name__)
            logger.info("Kafka runtime ingestion consumer stopped.")

    async def start(self) -> None:
        """
        Idempotently launch the background Kafka consumer loop without blocking
        FastAPI HTTP startup or spawning duplicate consumer tasks.
        """
        if not settings.KAFKA_CONSUMER_ENABLED:
            return
        async with self._lifecycle_lock.get():
            if self._task is not None and not self._task.done():
                return
            stop_event = asyncio.Event()
            self._stop_event = stop_event
            self._task = asyncio.create_task(self._run_loop(stop_event))

    async def stop(self) -> None:
        """Stop the background Kafka consumer cleanly and guarantee zero leaked tasks."""
        async with self._lifecycle_lock.get():
            stop_event = self._stop_event
            task = self._task
            self._stop_event = None
            self._task = None

        if stop_event is not None:
            stop_event.set()
        if task is not None:
            if not task.done():
                try:
                    await asyncio.wait_for(
                        task,
                        timeout=float(settings.KAFKA_CONSUMER_POLL_TIMEOUT_SECONDS) + 2.5,
                    )
                except asyncio.TimeoutError:
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                except asyncio.CancelledError:
                    pass
                except Exception as exc:
                    logger.warning(
                        "Kafka consumer background task exited with %s during shutdown.",
                        type(exc).__name__,
                    )
            elif not task.cancelled():
                _ = task.exception()


def build_kafka_ingestion_bridge_from_settings(
    settings_obj: Optional[Any] = None,
    **kwargs: Any,
) -> KafkaIngestionBridge:
    """
    Construct a `KafkaIngestionBridge` wired with the guarded Sigma / Alert orchestration
    hook and trusted sensor-to-tenant boundary resolved from settings
    (`KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT` defaults `True`).
    """
    effective_cfg = settings_obj if settings_obj is not None else settings
    if "detection_hook" not in kwargs:
        from app.detection.sigma_factory import resolve_safe_runtime_detection_hook

        kwargs["detection_hook"] = resolve_safe_runtime_detection_hook(effective_cfg)
    if "sensor_tenant_map" not in kwargs:
        getter = getattr(effective_cfg, "get_kafka_sensor_tenant_map", None)
        if callable(getter):
            kwargs["sensor_tenant_map"] = getter()
    if "require_trusted_sensor_tenant" not in kwargs:
        kwargs["require_trusted_sensor_tenant"] = bool(
            getattr(effective_cfg, "KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT", True)
        )
    return KafkaIngestionBridge(**kwargs)


kafka_ingestion_bridge = KafkaIngestionBridge()
