from datetime import timedelta, timezone
import ipaddress
import json
import logging
import math
import re
from typing import Dict, List, Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("autosoc")

_TI_PROVIDER_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_SUPPORTED_LLM_PROVIDERS = frozenset({"ollama", "fixture"})
_SUPPORTED_EMBEDDING_PROVIDERS = frozenset({"unconfigured", "fixture", "local_ollama"})
_SUPPORTED_OLLAMA_API_MODES = frozenset({"embed", "embeddings"})
_KNOWLEDGE_COLLECTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,62}$")
DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES: Dict[str, float] = {
    "incident_postmortem": 0.38,
    "detection_guidance": 0.45,
    "mitre_attack": 0.45,
    "threat_playbook": 0.48,
    "ioc_context": 0.48,
    "vendor_advisory": 0.48,
}
_VALID_APP_ENVS = frozenset({"development", "testing", "staging", "production"})
_FORBIDDEN_ENDPOINT_CHARS = frozenset("@/?#\\;,'\"")


def _has_unsafe_chars(value: str, *, allow_colon_brackets: bool = False) -> bool:
    for ch in value:
        if ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in _FORBIDDEN_ENDPOINT_CHARS:
            return True
        if not allow_colon_brackets and ch in ":[]":
            return True
    return False


def _validate_dns_or_ipv4_host(host: str) -> None:
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(f"Invalid hostname format: {host!r}")
    if _has_unsafe_chars(host, allow_colon_brackets=False):
        raise ValueError(f"Invalid characters in hostname: {host!r}")


def _validate_http_base_url(value: Optional[str], field_name: str) -> Optional[str]:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        raise ValueError(f"{field_name} must not contain whitespace or control characters")
    parsed = urlsplit(stripped)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{field_name} must be an http or https URL with host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} has an invalid TCP port") from exc
    if port is not None and (port < 1 or port > 65535):
        raise ValueError(f"{field_name} port out of range [1, 65535]")
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name} must not embed URL credentials")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{field_name} must not contain query parameters or fragments")
    return f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path}".rstrip("/")


class Settings(BaseSettings):
    PROJECT_NAME: str = Field(default="AutoSOC API", min_length=1)
    VERSION: str = Field(default="0.1.0", min_length=1)
    API_V1_STR: str = Field(default="/api/v1", min_length=2)
    APP_ENV: str = "development"
    DEBUG: bool = False

    # Security event normalization & validation policy (Day 33)
    EVENT_CHECK_STALENESS: bool = False
    EVENT_STALE_DAYS: int = Field(default=30, ge=1, le=3650)
    EVENT_FUTURE_SKEW_SECONDS: int = Field(default=300, ge=0, le=86400)
    NAIVE_TIMESTAMP_FALLBACK_TIMEZONE: Optional[str] = None

    @field_validator("EVENT_CHECK_STALENESS", mode="before")
    @classmethod
    def _validate_event_check_staleness(cls, value: object) -> bool:
        if not isinstance(value, bool):
            raise ValueError("EVENT_CHECK_STALENESS must be a boolean")
        return value

    @field_validator("EVENT_STALE_DAYS", "EVENT_FUTURE_SKEW_SECONDS", mode="before")
    @classmethod
    def _reject_bool_float_event_window(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("Event timestamp window setting must be an integer")
        return value

    @field_validator("NAIVE_TIMESTAMP_FALLBACK_TIMEZONE")
    @classmethod
    def _validate_naive_fallback_timezone(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("NAIVE_TIMESTAMP_FALLBACK_TIMEZONE must be a string or null")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("NAIVE_TIMESTAMP_FALLBACK_TIMEZONE must not contain control characters")
        cleaned = value.strip()
        if not cleaned:
            return None
        if cleaned.upper() in ("UTC", "Z"):
            return "UTC"
        offset_match = re.fullmatch(r"([+-])(\d{2}):(\d{2})", cleaned)
        if offset_match:
            sign = 1 if offset_match.group(1) == "+" else -1
            hours = int(offset_match.group(2))
            minutes = int(offset_match.group(3))
            if hours > 23 or minutes > 59 or (hours == 23 and minutes > 59):
                raise ValueError(f"Invalid UTC offset timezone: {cleaned!r}")
            _ = timezone(sign * timedelta(hours=hours, minutes=minutes))
            return cleaned
        try:
            ZoneInfo(cleaned)
        except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
            raise ValueError(f"Unknown fallback timezone {cleaned!r}") from exc
        return cleaned

    # Logging
    LOG_LEVEL: str = "INFO"

    # Infrastructure client timeouts (seconds)
    INFRA_CONNECT_TIMEOUT_SECONDS: float = Field(default=3.0, gt=0.0, le=30.0)
    INFRA_HEALTH_TIMEOUT_SECONDS: float = Field(default=2.0, gt=0.0, le=30.0)

    # HTTP payload guardrails and explicit CORS origin allowlist
    MAX_REQUEST_BODY_BYTES: int = Field(default=262_144, ge=65_536, le=10_485_760)
    CORS_ALLOW_ORIGINS: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )

    @field_validator("MAX_REQUEST_BODY_BYTES", mode="before")
    @classmethod
    def _reject_bool_max_request_body_bytes(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("MAX_REQUEST_BODY_BYTES must be an integer")
        return value

    @field_validator("CORS_ALLOW_ORIGINS", mode="before")
    @classmethod
    def _normalize_cors_allow_origins(cls, value: object) -> list[str]:
        if isinstance(value, str):
            raw_items = value.split(",")
        elif isinstance(value, (list, tuple)):
            if any(not isinstance(item, str) for item in value):
                raise ValueError("CORS_ALLOW_ORIGINS entries must be strings")
            raw_items = list(value)
        else:
            raise ValueError("CORS_ALLOW_ORIGINS must be a list of origin strings")

        normalized: list[str] = []
        for raw_item in raw_items:
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_item):
                raise ValueError("CORS_ALLOW_ORIGINS contains invalid control characters")
            item = raw_item.strip()
            if not item:
                continue
            if item == "*":
                normalized.append("*")
                continue
            if any(ch.isspace() for ch in item):
                raise ValueError("CORS origins must not contain whitespace")
            parsed = urlsplit(item)
            try:
                _ = parsed.port
            except ValueError as exc:
                raise ValueError("CORS origin contains an invalid port") from exc
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in ("", "/")
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("CORS origins must be valid http:// or https:// origins without path, query, or credentials")
            normalized.append(item.rstrip("/"))
        if not normalized:
            raise ValueError("CORS_ALLOW_ORIGINS must contain at least one valid origin")
        return normalized

    @field_validator("PROJECT_NAME", "VERSION")
    @classmethod
    def validate_non_blank_metadata(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned:
            raise ValueError("Platform metadata field must not be blank")
        return cleaned

    @field_validator("API_V1_STR")
    @classmethod
    def validate_api_v1_prefix(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned.startswith("/") or len(cleaned) < 2:
            raise ValueError("API_V1_STR must be a non-root path prefix starting with '/'")
        return cleaned.rstrip("/")

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        normalized = str(value or "").strip().upper()
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if normalized not in valid_levels:
            raise ValueError(
                f"LOG_LEVEL must be one of {valid_levels}, got: {value!r}"
            )
        return normalized

    # Postgres
    POSTGRES_SERVER: str = Field(default="localhost", min_length=1)
    POSTGRES_USER: str = Field(default="autosoc", min_length=1)
    POSTGRES_PASSWORD: str = "autosoc_pass"
    POSTGRES_DB: str = Field(default="autosoc_db", min_length=1)
    POSTGRES_PORT: str = "5432"

    @property
    def async_database_uri(self) -> str:
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    # Redis & Level-1 Deduplication Cache (Day 34)
    REDIS_HOST: str = Field(default="localhost", min_length=1)
    REDIS_PORT: int = Field(default=6379, ge=1, le=65535)
    DEDUP_REDIS_ENABLED: bool = True
    DEDUP_CACHE_TTL_SECONDS: int = Field(default=300, ge=1, le=604800)
    DEDUP_REDIS_OP_TIMEOUT_SECONDS: float = Field(default=1.0, gt=0.0, le=30.0)

    @property
    def redis_uri(self) -> str:
        return f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/0"

    # Qdrant
    QDRANT_HOST: str = Field(default="localhost", min_length=1)
    QDRANT_PORT: int = Field(default=6333, ge=1, le=65535)
    QDRANT_OPERATION_TIMEOUT_SECONDS: float = Field(default=15.0, gt=0.0, le=120.0)

    # Kafka & Runtime Ingestion Bridge (Day 34)
    KAFKA_BROKERS: str = Field(
        default="localhost:9092",
        min_length=1,
        validation_alias=AliasChoices("KAFKA_BROKERS", "KAFKA_BOOTSTRAP_SERVERS"),
    )
    KAFKA_CONSUMER_ENABLED: bool = True
    KAFKA_CONSUMER_GROUP_ID: str = Field(
        default="autosoc-ingestion-workers", min_length=1, max_length=128
    )
    KAFKA_CONSUMER_AUTO_OFFSET_RESET: str = "earliest"
    KAFKA_CONSUMER_POLL_TIMEOUT_SECONDS: float = Field(default=0.5, gt=0.05, le=10.0)
    KAFKA_PRODUCER_FLUSH_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0.1, le=60.0)
    KAFKA_CONSUMER_MAX_RETRIES: int = Field(default=2, ge=0, le=10)
    KAFKA_CONSUMER_RETRY_BASE_DELAY_SECONDS: float = Field(default=0.1, ge=0.0, le=10.0)
    KAFKA_CONSUMER_RETRY_MAX_DELAY_SECONDS: float = Field(default=2.0, ge=0.0, le=60.0)

    @field_validator("APP_ENV")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in _VALID_APP_ENVS:
            raise ValueError(
                f"APP_ENV must be one of {sorted(_VALID_APP_ENVS)}, got: {value!r}"
            )
        return normalized

    @field_validator("POSTGRES_PORT")
    @classmethod
    def validate_postgres_port(cls, value: str) -> str:
        raw = str(value or "").strip()
        if not raw.isdigit():
            raise ValueError("POSTGRES_PORT must be a numeric TCP port between 1 and 65535")
        port_num = int(raw)
        if port_num < 1 or port_num > 65535:
            raise ValueError("POSTGRES_PORT must be between 1 and 65535")
        return str(port_num)

    @field_validator("REDIS_PORT", "QDRANT_PORT", mode="before")
    @classmethod
    def validate_int_port_not_bool(cls, value):
        if isinstance(value, bool):
            raise ValueError("Port must be an integer between 1 and 65535, not boolean")
        return value

    @field_validator(
        "INFRA_CONNECT_TIMEOUT_SECONDS",
        "INFRA_HEALTH_TIMEOUT_SECONDS",
        "QDRANT_OPERATION_TIMEOUT_SECONDS",
        "KNOWLEDGE_QDRANT_TIMEOUT_SECONDS",
        mode="before",
    )
    @classmethod
    def validate_timeout_not_bool(cls, value):
        if isinstance(value, bool):
            raise ValueError("Timeout must be a positive numeric duration, not boolean")
        return value

    @field_validator(
        "POSTGRES_SERVER",
        "POSTGRES_USER",
        "POSTGRES_DB",
        "REDIS_HOST",
        "QDRANT_HOST",
        "KAFKA_BROKERS",
    )
    @classmethod
    def validate_non_empty_endpoint_field(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned:
            raise ValueError("Configuration host/database/broker field must not be blank")
        return cleaned

    @field_validator("POSTGRES_SERVER", "REDIS_HOST", "QDRANT_HOST")
    @classmethod
    def validate_safe_host_field(cls, value: str) -> str:
        if value.startswith("["):
            if not value.endswith("]") or _has_unsafe_chars(value, allow_colon_brackets=True):
                raise ValueError(f"Invalid bracketed IPv6 host value: {value!r}")
            try:
                ipaddress.IPv6Address(value[1:-1])
            except ValueError as exc:
                raise ValueError(f"Invalid bracketed IPv6 host value: {value!r}") from exc
            return value
        _validate_dns_or_ipv4_host(value)
        return value

    @field_validator("DEDUP_REDIS_ENABLED", "KAFKA_CONSUMER_ENABLED", mode="before")
    @classmethod
    def validate_day34_bool_flags(cls, value: object) -> bool:
        if not isinstance(value, bool):
            raise ValueError("Boolean feature flag must be true or false")
        return value

    @field_validator("DEDUP_CACHE_TTL_SECONDS", "KAFKA_CONSUMER_MAX_RETRIES", mode="before")
    @classmethod
    def validate_day34_int_bounds(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("Setting must be an integer, not boolean or float")
        return value

    @field_validator("KAFKA_CONSUMER_GROUP_ID")
    @classmethod
    def validate_kafka_consumer_group(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("KAFKA_CONSUMER_GROUP_ID must be a non-empty token without whitespace")
        return cleaned

    @field_validator("KAFKA_CONSUMER_AUTO_OFFSET_RESET")
    @classmethod
    def validate_kafka_offset_reset(cls, value: str) -> str:
        cleaned = str(value or "").strip().lower()
        if cleaned not in ("earliest", "latest"):
            raise ValueError("KAFKA_CONSUMER_AUTO_OFFSET_RESET must be 'earliest' or 'latest'")
        return cleaned

    @field_validator("KAFKA_BROKERS")
    @classmethod
    def validate_kafka_brokers(cls, value: str) -> str:
        parts = [part.strip() for part in value.split(",")]
        if not parts or any(not p for p in parts):
            raise ValueError("KAFKA_BROKERS must not contain empty broker entries")
        deduped: List[str] = []
        seen = set()
        for broker in parts:
            if _has_unsafe_chars(broker, allow_colon_brackets=True):
                raise ValueError(f"Invalid characters in Kafka broker endpoint {broker!r}")
            if broker.startswith("["):
                # Bracketed IPv6 host or [ipv6]:port
                host_part, sep, rest = broker[1:].partition("]")
                if not sep or not host_part:
                    raise ValueError(f"Invalid bracketed IPv6 Kafka broker endpoint {broker!r}")
                try:
                    ipaddress.IPv6Address(host_part)
                except ValueError as exc:
                    raise ValueError(f"Invalid IPv6 host in Kafka broker endpoint {broker!r}") from exc
                if rest:
                    if not rest.startswith(":") or not rest[1:].isdigit():
                        raise ValueError(f"Invalid Kafka broker endpoint {broker!r}")
                    port_num = int(rest[1:])
                    if port_num < 1 or port_num > 65535:
                        raise ValueError(f"Kafka broker port out of range [1, 65535]: {broker!r}")
            elif ":" in broker:
                host, _, port_str = broker.rpartition(":")
                if not host.strip() or not port_str.isdigit():
                    raise ValueError(f"Invalid Kafka broker endpoint {broker!r}")
                _validate_dns_or_ipv4_host(host.strip())
                port_num = int(port_str)
                if port_num < 1 or port_num > 65535:
                    raise ValueError(f"Kafka broker port out of range [1, 65535]: {broker!r}")
            else:
                _validate_dns_or_ipv4_host(broker)
            norm_key = broker.lower()
            if norm_key not in seen:
                seen.add(norm_key)
                deduped.append(broker)
        return ",".join(deduped)

    # Threat Intelligence Providers (Day 10)
    TI_ENABLED: bool = False
    TI_PROVIDERS: str = ""
    TI_TIMEOUT_SECONDS: float = Field(default=3.0, gt=0.0, le=30.0)
    TI_CACHE_TTL_SECONDS: int = Field(default=300, ge=1, le=86400)
    TI_MAX_OBSERVABLES_PER_EVENT: int = Field(default=10, ge=1, le=100)
    TI_USE_REDIS_CACHE: bool = True

    # Threat Intelligence Reliability & Circuit Breaker (Day 11)
    TI_MAX_RETRIES: int = Field(default=2, ge=0, le=5)
    TI_RETRY_BASE_DELAY_SECONDS: float = Field(default=0.25, ge=0.0, le=10.0)
    TI_RETRY_MAX_DELAY_SECONDS: float = Field(default=5.0, ge=0.0, le=30.0)
    TI_CIRCUIT_BREAKER_THRESHOLD: int = Field(default=3, ge=1, le=50)
    TI_CIRCUIT_BREAKER_COOLDOWN_SECONDS: float = Field(default=60.0, ge=1.0, le=3600.0)

    # Optional external TI credentials via environment (never logged or serialized)
    TI_VIRUSTOTAL_API_KEY: Optional[SecretStr] = None
    TI_ABUSEIPDB_API_KEY: Optional[SecretStr] = None
    TI_OTX_API_KEY: Optional[SecretStr] = None
    TI_GENERIC_API_KEY: Optional[SecretStr] = None
    TI_GENERIC_BASE_URL: Optional[str] = None

    # Local LLM Foundation (Day 12 / Phase 4 Day 78-81 - disabled by default; local Ollama runtime)
    LLM_ENABLED: bool = False
    LLM_PROVIDER: str = "ollama"
    LLM_MODEL: str = ""
    LLM_BASE_URL: Optional[str] = "http://localhost:11434"
    LLM_TIMEOUT_SECONDS: float = Field(default=30.0, gt=0.0, le=300.0)
    LLM_MAX_TOKENS: int = Field(default=512, ge=1, le=32768)
    LLM_TEMPERATURE: float = Field(default=0.1, ge=0.0, le=2.0)
    LLM_STRUCTURED_OUTPUT_ENABLED: bool = True
    LLM_MAX_RESPONSE_BYTES: int = Field(default=262_144, ge=1024, le=4_194_304)
    LLM_OLLAMA_KEEP_ALIVE: Optional[str] = None
    LLM_OLLAMA_NUM_CTX: Optional[int] = Field(default=None, ge=128, le=131_072)
    # Controlled staging provisional route mounting gate (fail-closed False by default; forbidden in production)
    LLM_PROVISIONAL_ROUTES_ENABLED: bool = False
    # Proposed Phase 5 multi-agent route mounting gate (fail-closed False by default; forbidden in production;
    # NOT mounted in backend/main.py or router.py pending Project Owner approval & contract freeze)
    AGENTS_ROUTES_ENABLED: bool = False
    # Configurable heuristic chars-per-token factor for RAG pre-inference budgeting (CAL-92-01; default 3.5 kept for compatibility)
    LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE: float = Field(default=3.5, gt=0.5, le=16.0)

    @field_validator("LLM_ENABLED", "LLM_STRUCTURED_OUTPUT_ENABLED", "LLM_PROVISIONAL_ROUTES_ENABLED", "AGENTS_ROUTES_ENABLED", mode="before")
    @classmethod
    def _validate_llm_bool_settings(cls, value: object) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered == "true":
                return True
            if lowered == "false":
                return False
        raise ValueError("LLM boolean setting must be true or false")

    @field_validator("LLM_MAX_TOKENS", "LLM_MAX_RESPONSE_BYTES", "LLM_OLLAMA_NUM_CTX", mode="before")
    @classmethod
    def _reject_bool_float_llm_ints(cls, value: object, info: object) -> object:
        if info.field_name == "LLM_OLLAMA_NUM_CTX" and value is None:
            return None
        if isinstance(value, str) and info.field_name == "LLM_OLLAMA_NUM_CTX" and not value.strip():
            return None
        if isinstance(value, (bool, float)):
            raise ValueError(f"{info.field_name} must be an integer")
        return value

    @field_validator("LLM_TIMEOUT_SECONDS", "LLM_TEMPERATURE", "LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE", mode="before")
    @classmethod
    def _reject_bad_llm_floats(cls, value: object, info: object) -> object:
        if isinstance(value, bool):
            raise ValueError(f"{info.field_name} must be a finite number")
        if isinstance(value, (int, float)):
            fval = float(value)
            if math.isnan(fval) or math.isinf(fval):
                raise ValueError(f"{info.field_name} must be finite")
        return value

    @field_validator("LLM_PROVIDER")
    @classmethod
    def validate_llm_provider(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in _SUPPORTED_LLM_PROVIDERS:
            raise ValueError(
                f"Unsupported LLM_PROVIDER {value!r}; allowed providers: {sorted(_SUPPORTED_LLM_PROVIDERS)}"
            )
        return normalized

    @field_validator("LLM_MODEL")
    @classmethod
    def validate_llm_model(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("LLM_MODEL must not contain control characters")
        if len(cleaned) > 128:
            raise ValueError("LLM_MODEL must not exceed 128 characters")
        return cleaned

    @field_validator("LLM_BASE_URL")
    @classmethod
    def validate_llm_base_url(cls, value: Optional[str]) -> Optional[str]:
        return _validate_http_base_url(value, "LLM_BASE_URL")

    @field_validator("LLM_OLLAMA_KEEP_ALIVE", mode="before")
    @classmethod
    def validate_llm_ollama_keep_alive(cls, value: object) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("LLM_OLLAMA_KEEP_ALIVE must be a duration string (e.g. '5m', '0')")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("LLM_OLLAMA_KEEP_ALIVE invalid length or control characters")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > 32:
            raise ValueError("LLM_OLLAMA_KEEP_ALIVE invalid length or control characters")
        if not re.fullmatch(r"(?:-1|0|\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h)?)", cleaned):
            raise ValueError(
                "LLM_OLLAMA_KEEP_ALIVE must be a valid Ollama duration string (e.g. '5m', '30s', '0', '-1')"
            )
        return cleaned

    @property
    def enabled_ti_providers(self) -> List[str]:
        """Ordered, deduplicated lowercase TI provider identifiers from TI_PROVIDERS."""
        if not self.TI_ENABLED or not self.TI_PROVIDERS:
            return []
        seen: List[str] = []
        for raw in self.TI_PROVIDERS.split(","):
            item = raw.strip().lower()
            if item and item not in seen:
                seen.append(item)
        return seen

    @field_validator("TI_PROVIDERS")
    @classmethod
    def validate_ti_providers(cls, value: str) -> str:
        if not value or not value.strip():
            return ""
        for raw in value.split(","):
            item = raw.strip()
            if not item:
                continue
            if not _TI_PROVIDER_NAME_RE.match(item):
                raise ValueError(
                    f"Invalid TI provider identifier {item!r}; allowed pattern [a-zA-Z0-9_.-]"
                )
        return value

    @field_validator("TI_GENERIC_BASE_URL")
    @classmethod
    def validate_ti_generic_base_url(cls, value: Optional[str]) -> Optional[str]:
        return _validate_http_base_url(value, "TI_GENERIC_BASE_URL")

    # Sigma Rule-Based Detection (Day 38 - disabled by default until activation week)
    SIGMA_DETECTION_ENABLED: bool = False
    SIGMA_RULES_DIR: Optional[str] = None
    SIGMA_TRUSTED_ROOT: Optional[str] = None
    SIGMA_RULE_EXTENSIONS: str = ".yml,.yaml"
    SIGMA_MAX_RULES: int = Field(default=64, ge=1, le=512)
    SIGMA_MAX_RULE_BYTES: int = Field(default=65_536, ge=1, le=1_048_576)
    SIGMA_FAIL_ON_INVALID_RULES: bool = False

    # Week 7 Alert Deduplication, Incident Grouping & Realtime Polling (Days 44-45)
    ALERT_DEDUP_WINDOW_SECONDS: int = Field(default=300, ge=1, le=86_400)
    ALERT_MIN_SEVERITY: int = Field(default=2, ge=1, le=5)
    ALERT_ALLOW_UNKNOWN_HOST_SENTINEL: bool = False
    INCIDENT_GROUPING_WINDOW_SECONDS: int = Field(default=900, ge=1, le=86_400)
    INCIDENT_GROUPING_ANCHOR_POLICY: str = "fixed_first_seen"
    ALERT_POLLING_CURSOR_OVERLAP_SECONDS: int = Field(default=0, ge=0, le=60)
    WEEK7_RATE_LIMIT_ENABLED: bool = True
    WEEK7_RATE_LIMIT_PER_MINUTE: int = Field(default=1000, ge=1, le=100_000)
    WEEK7_AUTH_RATE_LIMIT_PER_MINUTE: int = Field(default=10, ge=1, le=1000)
    RATE_LIMIT_TRUST_PROXY_HEADERS: bool = False
    RATE_LIMIT_TRUSTED_PROXY_CIDRS: str = ""
    AUTH_ENFORCE_EVENT_ROUTES: bool = False
    WEEK7_ALERT_ORCHESTRATION_ENABLED: bool = False
    DETERMINISTIC_ALERT_BRIDGE_ENABLED: bool = False
    KAFKA_SENSOR_TENANT_MAP_JSON: Optional[str] = None
    KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT: bool = True

    # Phase 3 Approved Functional Login & JWT Authentication (Day 67-68 - fail-closed until configured)
    AUTH_PROVIDER_MODE: str = "local_jwt_password"
    AUTH_JWT_SECRET: Optional[SecretStr] = None
    AUTH_JWT_ISSUER: str = Field(default="autosoc-api", min_length=1, max_length=128)
    AUTH_JWT_AUDIENCE: str = Field(default="autosoc-operators", min_length=1, max_length=128)
    AUTH_ACCESS_TOKEN_EXPIRE_SECONDS: int = Field(default=900, ge=60, le=86_400)
    AUTH_REFRESH_TOKEN_EXPIRE_SECONDS: int = Field(default=28_800, ge=300, le=604_800)
    AUTH_MAX_FAILED_LOGIN_ATTEMPTS: int = Field(default=5, ge=1, le=50)
    AUTH_LOCKOUT_SECONDS: int = Field(default=300, ge=30, le=86_400)
    AUTH_BOOTSTRAP_USERS_JSON: Optional[SecretStr] = None

    # Phase 3 Threat Intelligence Feeds & Knowledge / Qdrant RAG Foundation (Week 8 Day 50-51 - disabled by default)
    TI_FEED_INGESTION_ENABLED: bool = False
    TI_PERSISTENCE_ENABLED: bool = False
    KNOWLEDGE_RAG_ENABLED: bool = False
    KNOWLEDGE_QDRANT_COLLECTION: str = "autosoc_knowledge_v1"
    KNOWLEDGE_COLLECTION_VERSION: str = "1.0.0"
    KNOWLEDGE_EMBEDDING_PROVIDER: str = "unconfigured"
    KNOWLEDGE_EMBEDDING_MODEL: str = ""
    KNOWLEDGE_EMBEDDING_DIMENSION: int = Field(default=384, ge=1, le=4096)
    KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0.0, le=120.0)
    KNOWLEDGE_EMBEDDING_BASE_URL: Optional[str] = None
    KNOWLEDGE_OLLAMA_API_MODE: str = "embed"
    KNOWLEDGE_OLLAMA_NUM_CTX: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    KNOWLEDGE_QDRANT_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0.0, le=60.0)
    KNOWLEDGE_MAX_DOCUMENT_BYTES: int = Field(default=262_144, ge=1024, le=1_048_576)
    KNOWLEDGE_CHUNK_SIZE_CHARS: int = Field(default=800, ge=100, le=4000)
    KNOWLEDGE_CHUNK_OVERLAP_CHARS: int = Field(default=100, ge=0, le=1000)
    KNOWLEDGE_MAX_CHUNKS_PER_DOCUMENT: int = Field(default=64, ge=1, le=512)
    KNOWLEDGE_EMBED_BATCH_SIZE: int = Field(default=16, ge=1, le=128)
    KNOWLEDGE_RAG_TOP_K_DEFAULT: int = Field(default=5, ge=1, le=20)
    KNOWLEDGE_RAG_TOP_K_MAX: int = Field(default=20, ge=1, le=50)
    KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED: bool = True
    KNOWLEDGE_DOMAIN_MIN_SCORES: Dict[str, float] = Field(
        default_factory=lambda: dict(DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES)
    )

    @field_validator(
        "TI_FEED_INGESTION_ENABLED",
        "TI_PERSISTENCE_ENABLED",
        "KNOWLEDGE_RAG_ENABLED",
        "KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED",
        "KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT",
        mode="before",
    )
    @classmethod
    def _validate_phase3_knowledge_bools(cls, value: object) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered == "true":
                return True
            if lowered == "false":
                return False
        raise ValueError("Phase 3 Knowledge/TI boolean setting must be true or false")

    @field_validator(
        "KNOWLEDGE_EMBEDDING_DIMENSION",
        "KNOWLEDGE_MAX_DOCUMENT_BYTES",
        "KNOWLEDGE_CHUNK_SIZE_CHARS",
        "KNOWLEDGE_CHUNK_OVERLAP_CHARS",
        "KNOWLEDGE_MAX_CHUNKS_PER_DOCUMENT",
        "KNOWLEDGE_EMBED_BATCH_SIZE",
        "KNOWLEDGE_RAG_TOP_K_DEFAULT",
        "KNOWLEDGE_RAG_TOP_K_MAX",
        mode="before",
    )
    @classmethod
    def _reject_bool_float_knowledge_ints(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("Phase 3 Knowledge numeric limit must be an integer")
        return value

    @field_validator("KNOWLEDGE_QDRANT_COLLECTION")
    @classmethod
    def _validate_knowledge_collection_name(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not _KNOWLEDGE_COLLECTION_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                "KNOWLEDGE_QDRANT_COLLECTION must match ^[a-z][a-z0-9_]{2,62}$"
            )
        return cleaned

    @field_validator("KNOWLEDGE_COLLECTION_VERSION")
    @classmethod
    def _validate_knowledge_collection_version(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned or len(cleaned) > 32 or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("KNOWLEDGE_COLLECTION_VERSION must be a valid non-empty version string")
        return cleaned

    @field_validator("KNOWLEDGE_EMBEDDING_PROVIDER")
    @classmethod
    def _validate_knowledge_embedding_provider(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in _SUPPORTED_EMBEDDING_PROVIDERS:
            raise ValueError(
                f"Unsupported KNOWLEDGE_EMBEDDING_PROVIDER {value!r}; allowed: {sorted(_SUPPORTED_EMBEDDING_PROVIDERS)}"
            )
        return normalized

    @field_validator("KNOWLEDGE_EMBEDDING_MODEL")
    @classmethod
    def _validate_knowledge_embedding_model(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("KNOWLEDGE_EMBEDDING_MODEL must not contain control characters")
        if len(cleaned) > 128:
            raise ValueError("KNOWLEDGE_EMBEDDING_MODEL must not exceed 128 characters")
        return cleaned

    @field_validator("KNOWLEDGE_DOMAIN_MIN_SCORES", mode="before")
    @classmethod
    def _validate_knowledge_domain_min_scores(cls, value: object) -> Dict[str, float]:
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValueError("KNOWLEDGE_DOMAIN_MIN_SCORES must be valid JSON") from exc
        if not isinstance(value, dict):
            raise ValueError("KNOWLEDGE_DOMAIN_MIN_SCORES must be a mapping of domain to float")
        allowed_domains = set(DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES.keys())
        validated: Dict[str, float] = {}
        for raw_key, raw_score in value.items():
            if not isinstance(raw_key, str):
                raise ValueError("KNOWLEDGE_DOMAIN_MIN_SCORES keys must be strings")
            key = raw_key.strip().lower()
            if key not in allowed_domains:
                raise ValueError(f"Unsupported domain key in KNOWLEDGE_DOMAIN_MIN_SCORES: {raw_key!r}")
            if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
                raise ValueError(f"Invalid score threshold type for {key!r}")
            score_f = float(raw_score)
            if not math.isfinite(score_f) or score_f < 0.0 or score_f > 1.0:
                raise ValueError(f"Score threshold for {key!r} must be finite within [0.0, 1.0]")
            validated[key] = round(score_f, 4)
        return validated

    @field_validator("KNOWLEDGE_EMBEDDING_BASE_URL")
    @classmethod
    def _validate_knowledge_embedding_base_url(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, str) and not value.strip():
            return ""
        return _validate_http_base_url(value, "KNOWLEDGE_EMBEDDING_BASE_URL")

    @field_validator("KNOWLEDGE_OLLAMA_API_MODE")
    @classmethod
    def _validate_knowledge_ollama_api_mode(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in _SUPPORTED_OLLAMA_API_MODES:
            raise ValueError(
                f"Unsupported KNOWLEDGE_OLLAMA_API_MODE {value!r}; allowed: {sorted(_SUPPORTED_OLLAMA_API_MODES)}"
            )
        return normalized

    @field_validator(
        "ALERT_DEDUP_WINDOW_SECONDS",
        "ALERT_MIN_SEVERITY",
        "INCIDENT_GROUPING_WINDOW_SECONDS",
        "ALERT_POLLING_CURSOR_OVERLAP_SECONDS",
        "WEEK7_RATE_LIMIT_PER_MINUTE",
        "WEEK7_AUTH_RATE_LIMIT_PER_MINUTE",
        mode="before",
    )
    @classmethod
    def _reject_bool_float_week7_ints(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("Week 7 numeric setting must be an integer")
        return value

    @field_validator("AUTH_PROVIDER_MODE")
    @classmethod
    def _validate_auth_provider_mode(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in ("local_jwt_password", "external_oidc_jwks"):
            raise ValueError(
                "AUTH_PROVIDER_MODE must be 'local_jwt_password' or 'external_oidc_jwks'"
            )
        return normalized

    @field_validator("AUTH_JWT_SECRET")
    @classmethod
    def _validate_auth_jwt_secret(cls, value: Optional[SecretStr]) -> Optional[SecretStr]:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        if len(raw) < 32:
            raise ValueError("AUTH_JWT_SECRET must be at least 32 characters when configured")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise ValueError("AUTH_JWT_SECRET must not contain control characters")
        return SecretStr(raw)

    @field_validator("AUTH_BOOTSTRAP_USERS_JSON")
    @classmethod
    def _validate_auth_bootstrap_users_json(
        cls, value: Optional[SecretStr]
    ) -> Optional[SecretStr]:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        if "\x00" in raw or any((ord(ch) < 32 and ch not in ("\t", "\r", "\n")) or ord(ch) == 127 for ch in raw):
            raise ValueError("AUTH_BOOTSTRAP_USERS_JSON must not contain control characters")
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise ValueError("AUTH_BOOTSTRAP_USERS_JSON must decode to a JSON array")
        return SecretStr(raw)

    @field_validator(
        "AUTH_ACCESS_TOKEN_EXPIRE_SECONDS",
        "AUTH_REFRESH_TOKEN_EXPIRE_SECONDS",
        "AUTH_MAX_FAILED_LOGIN_ATTEMPTS",
        "AUTH_LOCKOUT_SECONDS",
        "KNOWLEDGE_OLLAMA_NUM_CTX",
        mode="before",
    )
    @classmethod
    def _reject_bool_float_auth_and_ctx_ints(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, (bool, float)):
            raise ValueError("Auth / context numeric setting must be an integer")
        return value

    @field_validator("AUTH_JWT_ISSUER", "AUTH_JWT_AUDIENCE")
    @classmethod
    def _validate_auth_claims_text(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("JWT issuer/audience must be non-blank without control characters")
        return cleaned

    @field_validator(
        "ALERT_ALLOW_UNKNOWN_HOST_SENTINEL",
        "WEEK7_RATE_LIMIT_ENABLED",
        "RATE_LIMIT_TRUST_PROXY_HEADERS",
        "AUTH_ENFORCE_EVENT_ROUTES",
        "WEEK7_ALERT_ORCHESTRATION_ENABLED",
        "DETERMINISTIC_ALERT_BRIDGE_ENABLED",
        "KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT",
        mode="before",
    )
    @classmethod
    def _validate_week7_bools(cls, value: object) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered == "true":
                return True
            if lowered == "false":
                return False
        raise ValueError("Week 7 boolean setting must be true or false")

    @field_validator("KAFKA_SENSOR_TENANT_MAP_JSON", mode="before")
    @classmethod
    def _validate_kafka_sensor_tenant_map_json(cls, value: object) -> Optional[str]:
        if value is None:
            return None
        from app.core.tenant import parse_sensor_tenant_map

        if isinstance(value, dict):
            import json as _json

            value = _json.dumps(value)
        if not isinstance(value, str):
            raise ValueError("KAFKA_SENSOR_TENANT_MAP_JSON must be a JSON object string")
        cleaned = value.strip()
        if not cleaned:
            return None
        parse_sensor_tenant_map(cleaned)
        return cleaned

    def get_kafka_sensor_tenant_map(self) -> dict[str, str]:
        """Return validated mapping of trusted `sensor_id -> tenant_id`."""
        from app.core.tenant import parse_sensor_tenant_map

        return parse_sensor_tenant_map(self.KAFKA_SENSOR_TENANT_MAP_JSON)

    @field_validator("RATE_LIMIT_TRUSTED_PROXY_CIDRS", mode="before")
    @classmethod
    def _validate_trusted_proxy_cidrs(cls, value: object) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("RATE_LIMIT_TRUSTED_PROXY_CIDRS must be a comma-separated string")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("RATE_LIMIT_TRUSTED_PROXY_CIDRS must not contain control characters")
        cleaned = value.strip()
        if not cleaned:
            return ""
        canonical: List[str] = []
        for raw_entry in cleaned.split(","):
            entry = raw_entry.strip()
            if not entry:
                raise ValueError("RATE_LIMIT_TRUSTED_PROXY_CIDRS must not contain empty CIDR entries")
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid trusted proxy IP/CIDR entry: {entry!r}") from exc
            if isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128 and net.network_address.ipv4_mapped is not None:
                net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, 32))
            norm_str = str(net)
            if norm_str not in canonical:
                canonical.append(norm_str)
        return ",".join(canonical)

    @field_validator("INCIDENT_GROUPING_ANCHOR_POLICY")
    @classmethod
    def _validate_incident_anchor_policy(cls, value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized not in ("fixed_first_seen", "sliding_last_seen"):
            raise ValueError(
                "INCIDENT_GROUPING_ANCHOR_POLICY must be 'fixed_first_seen' or 'sliding_last_seen'"
            )
        return normalized

    @field_validator("SIGMA_DETECTION_ENABLED", "SIGMA_FAIL_ON_INVALID_RULES", mode="before")
    @classmethod
    def _validate_sigma_bool_settings(cls, value: object) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered == "true":
                return True
            if lowered == "false":
                return False
        raise ValueError("Sigma boolean setting must be true or false")

    @field_validator("SIGMA_MAX_RULES", "SIGMA_MAX_RULE_BYTES", mode="before")
    @classmethod
    def _reject_bool_float_sigma_limits(cls, value: object) -> object:
        if isinstance(value, (bool, float)):
            raise ValueError("Sigma numeric limit must be an integer")
        return value

    @field_validator("SIGMA_RULE_EXTENSIONS", mode="before")
    @classmethod
    def _validate_sigma_rule_extensions(cls, value: object) -> str:
        from app.detection.sigma_config import normalize_sigma_rule_extensions

        return ",".join(normalize_sigma_rule_extensions(value))  # type: ignore[arg-type]

    @field_validator("SIGMA_TRUSTED_ROOT", "SIGMA_RULES_DIR", mode="before")
    @classmethod
    def _validate_sigma_optional_path(cls, value: object) -> Optional[str]:
        if value is None:
            return None
        from app.detection.sigma_config import _coerce_safe_raw_path

        return _coerce_safe_raw_path(value, "Sigma directory path")  # type: ignore[arg-type]

    def build_sigma_config(self):
        """Construct the validated immutable SigmaConfig bound to this Settings instance."""
        from app.detection.sigma_config import SigmaConfig

        return SigmaConfig.from_settings(self)

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        extra="ignore",
        case_sensitive=True,
    )

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        """Warn about unsafe configuration when running in production."""
        if self.APP_ENV == "production":
            if self.LLM_PROVISIONAL_ROUTES_ENABLED:
                raise ValueError(
                    "LLM_PROVISIONAL_ROUTES_ENABLED cannot be enabled when APP_ENV='production'"
                )
            if self.AGENTS_ROUTES_ENABLED:
                raise ValueError(
                    "AGENTS_ROUTES_ENABLED cannot be enabled when APP_ENV='production'"
                )
            if self.DEBUG:
                logger.warning(
                    "SECURITY WARNING: DEBUG=True is set in production environment. "
                    "This exposes internal details and must be disabled."
                )
            if self.POSTGRES_PASSWORD in ("autosoc_pass", "", "password", "secret"):
                logger.warning(
                    "SECURITY WARNING: POSTGRES_PASSWORD appears to be a default or "
                    "weak value in production. Rotate immediately."
                )
        if self.TI_RETRY_MAX_DELAY_SECONDS < self.TI_RETRY_BASE_DELAY_SECONDS:
            raise ValueError(
                "TI_RETRY_MAX_DELAY_SECONDS must be >= TI_RETRY_BASE_DELAY_SECONDS"
            )
        if self.KAFKA_CONSUMER_RETRY_MAX_DELAY_SECONDS < self.KAFKA_CONSUMER_RETRY_BASE_DELAY_SECONDS:
            raise ValueError(
                "KAFKA_CONSUMER_RETRY_MAX_DELAY_SECONDS must be >= KAFKA_CONSUMER_RETRY_BASE_DELAY_SECONDS"
            )
        # Validate LOG_LEVEL is a known Python logging level
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if self.LOG_LEVEL.upper() not in valid_levels:
            raise ValueError(
                f"LOG_LEVEL must be one of {valid_levels}, got: {self.LOG_LEVEL!r}"
            )
        if self.KNOWLEDGE_CHUNK_OVERLAP_CHARS >= self.KNOWLEDGE_CHUNK_SIZE_CHARS:
            raise ValueError(
                "KNOWLEDGE_CHUNK_OVERLAP_CHARS must be < KNOWLEDGE_CHUNK_SIZE_CHARS"
            )
        if self.KNOWLEDGE_RAG_TOP_K_DEFAULT > self.KNOWLEDGE_RAG_TOP_K_MAX:
            raise ValueError(
                "KNOWLEDGE_RAG_TOP_K_DEFAULT must be <= KNOWLEDGE_RAG_TOP_K_MAX"
            )
        from app.detection.sigma_config import SigmaConfig

        SigmaConfig.from_settings(self)
        return self


settings = Settings()
