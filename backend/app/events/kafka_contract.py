"""
AutoSOC - Phase 2 Kafka Topic, Message, and Error-Routing Contracts (Day 23)

Defines typed topic names, partition key derivation, correlation provenance
metadata, and retry-vs-terminal dead-letter routing contracts for future Kafka
streaming without implementing live Kafka producers, consumers, or DLQ workers.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Optional, Tuple, Union

from pydantic import BaseModel, Field

from app.core.logging import normalize_correlation_id, sanitize_log_text
from app.events.parser import SUPPORTED_PARSER_SOURCES
from app.events.schemas import IngestionEnvelope, SourceTypeEnum
from app.events.validation import MAX_RAW_PAYLOAD_BYTES, compute_raw_hash


class KafkaTopic(str, Enum):
    """Authoritative Phase 2 Kafka topic identifiers (design & routing contract)."""

    RAW_SYSMON = "autosoc.raw.sysmon"
    RAW_ZEEK = "autosoc.raw.zeek"
    RAW_SURICATA = "autosoc.raw.suricata"
    RAW_AUTH = "autosoc.raw.auth"

    ERRORS_INGESTION = "autosoc.errors.ingestion"
    ERRORS_PARSE = "autosoc.errors.parse"
    ERRORS_VALIDATION = "autosoc.errors.validation"
    UNSUPPORTED = "autosoc.unsupported"


class PipelineFailureStage(str, Enum):
    """Pipeline stage where a message failed processing."""

    INGESTION = "ingestion"
    PARSE = "parse"
    VALIDATION = "validation"
    UNSUPPORTED = "unsupported"


class FailureDisposition(str, Enum):
    """Whether a failure can be safely retried or requires dead-letter routing."""

    RETRYABLE = "retryable"
    TERMINAL = "terminal"


RAW_SOURCE_TOPIC_MAP: Dict[SourceTypeEnum, KafkaTopic] = {
    SourceTypeEnum.SYSMON: KafkaTopic.RAW_SYSMON,
    SourceTypeEnum.ZEEK: KafkaTopic.RAW_ZEEK,
    SourceTypeEnum.SURICATA: KafkaTopic.RAW_SURICATA,
    SourceTypeEnum.AUTH: KafkaTopic.RAW_AUTH,
    SourceTypeEnum.WINDOWS_EVENT_LOG: KafkaTopic.RAW_AUTH,
}

STAGE_TO_FAILURE_TOPIC: Dict[PipelineFailureStage, KafkaTopic] = {
    PipelineFailureStage.INGESTION: KafkaTopic.ERRORS_INGESTION,
    PipelineFailureStage.PARSE: KafkaTopic.ERRORS_PARSE,
    PipelineFailureStage.VALIDATION: KafkaTopic.ERRORS_VALIDATION,
    PipelineFailureStage.UNSUPPORTED: KafkaTopic.UNSUPPORTED,
}

# Reconciled Day 34 coordination summary: Linux syslog ('auth') and Windows EventLog XML
# ('windows_event_log') are implemented and route via autosoc.raw.auth; auditd remains deferred.
AUTH_SOURCE_COORDINATION_CONTRACT: Dict[str, object] = {
    "source_type": SourceTypeEnum.AUTH.value,
    "parser_implemented": True,
    "kafka_topic": KafkaTopic.RAW_AUTH.value,
    "payload_format": "Strict ISO 8601 Linux sshd/sudo/su/PAM syslog; windows_event_log uses XML auth events",
    "event_category": "auth",
    "event_types": ("auth.logon", "auth.logoff", "auth.failure"),
    "supported_windows_event_ids": ("4624", "4625", "4634", "4648", "4768", "4769", "4776"),
    "planned_future_sources": (
        SourceTypeEnum.AUDITD.value,
    ),
    "planned_future_windows_event_ids": ("4624", "4625", "4634", "4648", "4768", "4769", "4776"),
    "deferred_parsers_routed_to": KafkaTopic.UNSUPPORTED.value,
}

# Coordinated Day 24 contract summary for Zeek conn.log TSV telemetry alongside
# existing Zeek JSON objects on `autosoc.raw.zeek` (parser owned by Pranjal).
ZEEK_CONN_TSV_CONTRACT: Dict[str, object] = {
    "source_type": SourceTypeEnum.ZEEK.value,
    "kafka_topic": KafkaTopic.RAW_ZEEK.value,
    "accepted_formats": ("zeek_json", "zeek_conn_tsv"),
    "default_log_path": "conn",
    "directives": (
        "#separator",
        "#set_separator",
        "#empty_field",
        "#unset_field",
        "#path",
        "#fields",
        "#types",
    ),
    "default_directives": {
        "separator": "\\x09",
        "set_separator": ",",
        "empty_field": "(empty)",
        "unset_field": "-",
    },
    "column_ordering": "header_driven",
    "timestamp_representation": "epoch_float_or_decimal_seconds -> ISO 8601 UTC",
    "required_fields": ("ts",),
    "identity_and_network_fields": (
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
    ),
    "normalized_mapping": {
        "event_category": "network",
        "event_type": "network.connection",
        "host": "IngestionEnvelope.sensor_id",
        "source_event_id": "uid (unset '-' or blank -> null)",
    },
    "parse_failure_topic": KafkaTopic.ERRORS_PARSE.value,
    "validation_failure_topic": KafkaTopic.ERRORS_VALIDATION.value,
}

# Coordinated Day 25 contract summary for Zeek dns.log TSV telemetry alongside
# Zeek conn.log TSV and Zeek JSON objects on `autosoc.raw.zeek` (parser owned by Pranjal).
ZEEK_DNS_TSV_CONTRACT: Dict[str, object] = {
    "source_type": SourceTypeEnum.ZEEK.value,
    "kafka_topic": KafkaTopic.RAW_ZEEK.value,
    "accepted_formats": ("zeek_json", "zeek_conn_tsv", "zeek_dns_tsv"),
    "log_path": "dns",
    "format": "zeek_dns_tsv",
    "directives": (
        "#separator",
        "#set_separator",
        "#empty_field",
        "#unset_field",
        "#path",
        "#fields",
        "#types",
        "#open",
        "#close",
    ),
    "default_directives": {
        "separator": "\\x09",
        "set_separator": ",",
        "empty_field": "(empty)",
        "unset_field": "-",
    },
    "column_ordering": "header_driven",
    "timestamp_representation": "epoch_float_or_decimal_seconds -> ISO 8601 UTC",
    "required_fields": ("ts", "query"),
    "top_level_fields": (
        "ts",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "query",
    ),
    "dns_source_fields": (
        "trans_id",
        "rtt",
        "qclass",
        "qclass_name",
        "qtype",
        "qtype_name",
        "rcode",
        "rcode_name",
        "AA",
        "TC",
        "RD",
        "RA",
        "Z",
        "answers",
        "TTLs",
        "rejected",
        "log_type",
        "log_format",
    ),
    "vector_and_numeric_types": {
        "trans_id": "count",
        "qclass": "count",
        "qtype": "count",
        "rcode": "count",
        "Z": "count",
        "rtt": "interval",
        "answers": "vector[string]",
        "TTLs": "vector[interval]",
        "AA": "bool",
        "TC": "bool",
        "RD": "bool",
        "RA": "bool",
        "rejected": "bool",
    },
    "normalized_mapping": {
        "event_category": "network",
        "event_type": "network.dns",
        "severity": 1,
        "host": "IngestionEnvelope.sensor_id",
        "domain": "query (lowercased, trailing dot stripped; unset -> null)",
        "source_ip": "id.orig_h",
        "source_port": "id.orig_p",
        "destination_ip": "id.resp_h",
        "destination_port": "id.resp_p",
        "protocol": "service or proto (e.g. udp/tcp/dns)",
        "source_event_id": "uid (unset '-' or blank -> null)",
        "metadata.source_fields": "DNS attributes + provenance (log_type='dns', log_format='zeek_tsv')",
    },
    "unsupported_zeek_paths_status": "unsupported",
    "parse_failure_topic": KafkaTopic.ERRORS_PARSE.value,
    "validation_failure_topic": KafkaTopic.ERRORS_VALIDATION.value,
    "unsupported_topic": KafkaTopic.UNSUPPORTED.value,
}


class KafkaCorrelationMetadata(BaseModel):
    """Cross-topic provenance & tracing metadata preserved across pipeline stages."""

    correlation_id: str = Field(description="Validated request or trace correlation ID")
    ingestion_id: Optional[str] = Field(default=None, description="Delivery attempt UUID v4 when available")
    source_type: Optional[str] = Field(default=None, description="Telemetry source identifier")
    sensor_id: Optional[str] = Field(default=None, description="Originating sensor identifier")
    raw_hash: Optional[str] = Field(default=None, description="SHA-256 digest of raw_payload")
    ingest_time: Optional[str] = Field(default=None, description="ISO 8601 UTC receipt timestamp")
    pipeline_stage: PipelineFailureStage | str = Field(description="Originating pipeline stage")
    attempt: int = Field(default=1, ge=1, description="Delivery or processing attempt number")


class RawKafkaMessageContract(BaseModel):
    """Contract for raw telemetry messages targeting `autosoc.raw.*` topics."""

    topic: KafkaTopic
    partition_key: str
    envelope: IngestionEnvelope
    correlation: KafkaCorrelationMetadata


class DeadLetterEventContract(BaseModel):
    """
    Dead-letter envelope contract ensuring malformed, rejected, or unsupported
    events preserve raw evidence and sanitized error context without silent loss.
    """

    target_topic: KafkaTopic
    source_topic: Optional[str] = None
    partition_key: str
    failure_stage: PipelineFailureStage
    failure_disposition: FailureDisposition
    retryable: bool
    error_category: str
    error_summary: str
    raw_payload: str = Field(description="Preserved raw event payload or bounded excerpt when oversized")
    raw_hash: str = Field(description="SHA-256 digest of the original received payload")
    payload_size_bytes: int = Field(ge=0)
    raw_truncated: bool = False
    correlation: KafkaCorrelationMetadata
    failed_at: str


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_kafka_message_key(
    *,
    sensor_id: Optional[str],
    source_type: Optional[str],
    raw_hash: Optional[str],
    ingestion_id: Optional[str] = None,
) -> str:
    """
    Build a deterministic, credential-free Kafka partition key preserving
    per-sensor stream ordering while avoiding empty partition keys.
    """
    clean_sensor = sanitize_log_text(sensor_id or "", max_length=64)
    clean_source = sanitize_log_text(source_type or "unknown", max_length=32).lower()
    if clean_sensor:
        return f"{clean_source}:{clean_sensor}"
    if ingestion_id:
        return f"{clean_source}:{sanitize_log_text(ingestion_id, max_length=64)}"
    if raw_hash:
        return f"{clean_source}:{sanitize_log_text(raw_hash, max_length=71)}"
    return f"{clean_source}:anonymous"


def resolve_raw_topic(source_type: Union[SourceTypeEnum, str]) -> KafkaTopic:
    """Resolve the target `autosoc.raw.*` topic or `autosoc.unsupported`."""
    try:
        parsed = (
            source_type
            if isinstance(source_type, SourceTypeEnum)
            else SourceTypeEnum(str(source_type).strip().lower())
        )
    except ValueError:
        return KafkaTopic.UNSUPPORTED
    return RAW_SOURCE_TOPIC_MAP.get(parsed, KafkaTopic.UNSUPPORTED)


def _normalize_stage_and_topic(
    stage: PipelineFailureStage, source_type: Optional[str]
) -> Tuple[PipelineFailureStage, KafkaTopic]:
    normalized_source = str(source_type or "").strip().lower()
    if stage == PipelineFailureStage.UNSUPPORTED or (
        stage == PipelineFailureStage.PARSE
        and (
            normalized_source not in SUPPORTED_PARSER_SOURCES
            or resolve_raw_topic(normalized_source) == KafkaTopic.UNSUPPORTED
        )
    ):
        return PipelineFailureStage.UNSUPPORTED, KafkaTopic.UNSUPPORTED
    return stage, STAGE_TO_FAILURE_TOPIC[stage]


def resolve_failure_route(
    *,
    stage: PipelineFailureStage,
    error_category: str,
    error_summary: str,
    raw_payload: str,
    raw_hash: Optional[str] = None,
    source_type: Optional[str] = None,
    sensor_id: Optional[str] = None,
    ingestion_id: Optional[str] = None,
    ingest_time: Optional[str] = None,
    correlation_id: Optional[str] = None,
    source_topic: Optional[str] = None,
    attempt: int = 1,
    retryable: bool = False,
) -> DeadLetterEventContract:
    """
    Construct a sanitized dead-letter routing contract preserving raw evidence,
    provenance, and retry-vs-terminal classification for a pipeline failure.
    """
    effective_stage, target_topic = _normalize_stage_and_topic(stage, source_type)
    raw_bytes = raw_payload.encode("utf-8", errors="replace")
    payload_size_bytes = len(raw_bytes)
    truncated = payload_size_bytes > MAX_RAW_PAYLOAD_BYTES
    stored_payload = (
        raw_bytes[:MAX_RAW_PAYLOAD_BYTES].decode("utf-8", errors="replace")
        if truncated
        else raw_payload
    )
    computed_hash = raw_hash or compute_raw_hash(raw_payload)
    disposition = (
        FailureDisposition.RETRYABLE if retryable else FailureDisposition.TERMINAL
    )
    clean_cid = normalize_correlation_id(correlation_id)

    return DeadLetterEventContract(
        target_topic=target_topic,
        source_topic=source_topic,
        partition_key=build_kafka_message_key(
            sensor_id=sensor_id,
            source_type=source_type,
            raw_hash=computed_hash,
            ingestion_id=ingestion_id,
        ),
        failure_stage=effective_stage,
        failure_disposition=disposition,
        retryable=retryable,
        error_category=sanitize_log_text(error_category, max_length=64) or "unknown_error",
        error_summary=sanitize_log_text(error_summary, max_length=256) or "Processing failure",
        raw_payload=stored_payload,
        raw_hash=computed_hash,
        payload_size_bytes=payload_size_bytes,
        raw_truncated=truncated,
        correlation=KafkaCorrelationMetadata(
            correlation_id=clean_cid,
            ingestion_id=ingestion_id,
            source_type=source_type,
            sensor_id=sensor_id,
            raw_hash=computed_hash,
            ingest_time=ingest_time,
            pipeline_stage=effective_stage,
            attempt=max(1, attempt),
        ),
        failed_at=_utc_now_iso(),
    )
