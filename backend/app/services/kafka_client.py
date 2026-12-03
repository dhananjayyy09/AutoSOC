import asyncio
import json
import logging
import time
from typing import Any, Callable, Dict, Optional, Sequence, Union
from confluent_kafka import Consumer, Producer
from confluent_kafka.admin import AdminClient, NewTopic
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, LoopAsyncLock, classify_exception
from app.events.kafka_contract import (
    DeadLetterEventContract,
    RawKafkaMessageContract,
)

logger = logging.getLogger("autosoc")


class KafkaPublishError(Exception):
    """Raised when producing or flushing a Kafka message fails or times out."""


class KafkaService:
    def __init__(
        self,
        *,
        producer_factory: Optional[Callable[[Dict[str, Any]], Any]] = None,
        consumer_factory: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ):
        self.admin = None
        self.producer = None
        self._producer_factory = producer_factory
        self._consumer_factory = consumer_factory
        self._diagnostics = DependencyHealthTracker("kafka")
        self._lifecycle_lock = LoopAsyncLock()
        self._generation = 0

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def _close_unlocked(self) -> None:
        closed_any = False
        if self.producer is not None:
            producer = self.producer
            self.producer = None
            closed_any = True
            try:
                flush_fn = getattr(producer, "flush", None)
                if callable(flush_fn):
                    await asyncio.wait_for(
                        asyncio.to_thread(flush_fn, 1.0),
                        timeout=2.0,
                    )
            except Exception as exc:
                logger.warning("Error flushing Kafka producer (%s).", type(exc).__name__)
        if self.admin is not None:
            self.admin = None
            closed_any = True
        if closed_any:
            self._generation += 1
            self._diagnostics.record_closed()

    def _build_producer_sync(self) -> Any:
        conf = {
            "bootstrap.servers": settings.KAFKA_BROKERS,
            "acks": "all",
            "retries": 2,
        }
        if self._producer_factory is not None:
            return self._producer_factory(conf)
        return Producer(conf)

    def create_consumer(
        self,
        *,
        group_id: Optional[str] = None,
        auto_offset_reset: Optional[str] = None,
    ) -> Any:
        """
        Create a Kafka Consumer configured for manual offset commits only
        (`enable.auto.commit=False`).
        """
        conf = {
            "bootstrap.servers": settings.KAFKA_BROKERS,
            "group.id": group_id or settings.KAFKA_CONSUMER_GROUP_ID,
            "enable.auto.commit": False,
            "auto.offset.reset": auto_offset_reset or settings.KAFKA_CONSUMER_AUTO_OFFSET_RESET,
        }
        if self._consumer_factory is not None:
            return self._consumer_factory(conf)
        return Consumer(conf)

    async def ensure_topics(
        self,
        topics: Sequence[str],
        *,
        num_partitions: int = 1,
        replication_factor: int = 1,
        timeout_seconds: Optional[float] = None,
    ) -> bool:
        """
        Idempotently ensure Kafka topics exist on the broker via AdminClient.
        Returns True if verified/created cleanly; logs a warning and returns False
        without crashing if AdminClient is unavailable or topic creation degrades.
        """
        admin = self.admin
        if admin is None:
            return False
        clean_topics = [t.strip() for t in topics if isinstance(t, str) and t.strip()]
        if not clean_topics:
            return True

        op_timeout = max(
            1.0,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.KAFKA_PRODUCER_FLUSH_TIMEOUT_SECONDS
            ),
        )

        def _ensure_sync() -> bool:
            md = admin.list_topics(timeout=op_timeout)
            existing = set(getattr(md, "topics", {}).keys())
            missing = [t for t in clean_topics if t not in existing]
            if not missing:
                return True
            futures = admin.create_topics(
                [
                    NewTopic(
                        t,
                        num_partitions=max(1, int(num_partitions)),
                        replication_factor=max(1, int(replication_factor)),
                    )
                    for t in missing
                ],
                operation_timeout=op_timeout,
            )
            for topic_name, fut in futures.items():
                try:
                    fut.result(timeout=op_timeout)
                except Exception as exc:
                    if "TOPIC_ALREADY_EXISTS" not in str(exc):
                        logger.warning(
                            "Kafka create_topics warning for topic=%s (%s).",
                            topic_name,
                            type(exc).__name__,
                        )
            return True

        try:
            return await asyncio.wait_for(
                asyncio.to_thread(_ensure_sync),
                timeout=op_timeout + 2.0,
            )
        except Exception as exc:
            logger.warning("Kafka ensure_topics degraded (%s).", type(exc).__name__)
            return False

    async def _ensure_producer(self) -> Any:
        if self.producer is not None:
            return self.producer
        async with self._lifecycle_lock.get():
            if self.producer is None:
                self.producer = await asyncio.to_thread(self._build_producer_sync)
            return self.producer

    async def produce_message(
        self,
        *,
        topic: str,
        key: str,
        value: Union[str, bytes, Dict[str, Any]],
        headers: Optional[Dict[str, str]] = None,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        """
        Produce a single message to `topic` off the event loop and wait for
        broker delivery confirmation within bounded timeout.
        Never logs raw message payloads or credentials.
        """
        if not isinstance(topic, str) or not topic.strip():
            raise KafkaPublishError("Kafka topic must be a non-empty string")
        clean_topic = topic.strip()

        if isinstance(value, dict):
            payload_bytes = json.dumps(
                value, ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
        elif isinstance(value, str):
            payload_bytes = value.encode("utf-8")
        elif isinstance(value, bytes):
            payload_bytes = value
        else:
            raise KafkaPublishError("Kafka payload must be dict, str, or bytes")

        key_bytes = str(key or "").encode("utf-8")
        header_tuples = (
            [(str(k), str(v).encode("utf-8")) for k, v in headers.items() if v is not None]
            if headers
            else None
        )
        flush_timeout = max(
            0.2,
            float(
                timeout_seconds
                if timeout_seconds is not None
                else settings.KAFKA_PRODUCER_FLUSH_TIMEOUT_SECONDS
            ),
        )

        producer = await self._ensure_producer()
        delivery_outcome: Dict[str, Any] = {"err": None, "delivered": False}

        def _on_delivery(err: Any, _msg: Any) -> None:
            delivery_outcome["err"] = err
            delivery_outcome["delivered"] = err is None

        def _produce_and_flush_sync() -> int:
            producer.produce(
                topic=clean_topic,
                key=key_bytes,
                value=payload_bytes,
                headers=header_tuples,
                on_delivery=_on_delivery,
            )
            return int(producer.flush(flush_timeout))

        start = time.perf_counter()
        try:
            remaining = await asyncio.wait_for(
                asyncio.to_thread(_produce_and_flush_sync),
                timeout=flush_timeout + 1.0,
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
            logger.error(
                "Kafka produce failed on topic=%s [category=%s type=%s].",
                clean_topic,
                category.value,
                type(exc).__name__,
            )
            raise KafkaPublishError(f"Kafka produce error on topic {clean_topic}") from exc

        if delivery_outcome["err"] is not None or remaining > 0:
            err_detail = (
                f"delivery_error:{delivery_outcome['err']}"
                if delivery_outcome["err"] is not None
                else f"flush_timeout_remaining:{remaining}"
            )
            self._diagnostics.record_failure(
                category=ErrorCategory.DEPENDENCY_CONNECTION_ERROR,
                error_type="KafkaDeliveryError",
                summary=err_detail,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                log_failure=False,
            )
            logger.error(
                "Kafka message delivery failed on topic=%s (%s).",
                clean_topic,
                "broker_error" if delivery_outcome["err"] is not None else "flush_timeout",
            )
            raise KafkaPublishError(f"Kafka delivery failed for topic {clean_topic}")

        self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)

    async def publish_raw_envelope(
        self,
        contract: RawKafkaMessageContract,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        """Publish a validated RawKafkaMessageContract onto its target raw topic."""
        headers = {
            "X-Request-ID": contract.correlation.correlation_id,
            "autosoc-source-type": contract.correlation.source_type or "",
            "autosoc-ingestion-id": contract.correlation.ingestion_id or "",
            "autosoc-raw-hash": contract.correlation.raw_hash or "",
            "autosoc-pipeline-stage": str(
                getattr(contract.correlation.pipeline_stage, "value", contract.correlation.pipeline_stage)
            ),
            "autosoc-attempt": str(contract.correlation.attempt),
        }
        await self.produce_message(
            topic=contract.topic.value,
            key=contract.partition_key,
            value=contract.envelope.model_dump(mode="json"),
            headers=headers,
            timeout_seconds=timeout_seconds,
        )

    async def publish_dead_letter(
        self,
        contract: DeadLetterEventContract,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        """Publish a DeadLetterEventContract onto its exact failure or unsupported topic."""
        headers = {
            "X-Request-ID": contract.correlation.correlation_id,
            "autosoc-failure-stage": contract.failure_stage.value,
            "autosoc-failure-disposition": contract.failure_disposition.value,
            "autosoc-ingestion-id": contract.correlation.ingestion_id or "",
            "autosoc-raw-hash": contract.raw_hash,
            "autosoc-attempt": str(contract.correlation.attempt),
        }
        await self.produce_message(
            topic=contract.target_topic.value,
            key=contract.partition_key,
            value=contract.model_dump(mode="json"),
            headers=headers,
            timeout_seconds=timeout_seconds,
        )

    async def connect(self):
        async with self._lifecycle_lock.get():
            if self.admin is not None:
                await self._close_unlocked()
            connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
            start = time.perf_counter()
            try:
                # Minimal connection check using AdminClient off the asyncio event loop
                admin = await asyncio.to_thread(
                    AdminClient,
                    {"bootstrap.servers": settings.KAFKA_BROKERS},
                )
                await asyncio.wait_for(
                    asyncio.to_thread(admin.list_topics, timeout=connect_timeout),
                    timeout=connect_timeout + 1.0,
                )
                self.admin = admin
                self._generation += 1
                self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
                logger.info("Connected to Kafka successfully.")
            except asyncio.CancelledError:
                self.admin = None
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
                    "Failed to connect to Kafka [category=%s type=%s].",
                    category.value,
                    type(e).__name__,
                )
                self.admin = None

    async def close(self):
        async with self._lifecycle_lock.get():
            await self._close_unlocked()

    async def check_health(self) -> bool:
        admin = self.admin
        gen = self._generation
        if admin is None:
            self._diagnostics.record_uninitialized("Kafka AdminClient is not initialized")
            return False
        health_timeout = float(settings.INFRA_HEALTH_TIMEOUT_SECONDS)
        start = time.perf_counter()
        try:
            await asyncio.wait_for(
                asyncio.to_thread(admin.list_topics, timeout=health_timeout),
                timeout=health_timeout + 1.0,
            )
            if self._generation != gen or self.admin is not admin:
                return False
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            return True
        except Exception as exc:
            if self._generation == gen and self.admin is admin:
                self._diagnostics.record_failure(
                    category=classify_exception(exc),
                    error_type=type(exc).__name__,
                    summary=str(exc) or type(exc).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )
            return False

kafka_service = KafkaService()
