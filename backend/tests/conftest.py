"""
AutoSOC Pytest Configuration & Environment Isolation (Day 75 — ENV-71-01 Fix)

Ensures test cases observe deterministic repository default configuration from
`Settings(_env_file=None)` regardless of local developer `.env` auth bootstrap
or feature-flag overrides on the workstation, while preserving explicit
per-test overrides (`monkeypatch`, `Settings(_env_file=None, ...)`, FastAPI
`dependency_overrides`) and leaving the host `.env` untouched for live runs.
"""

from __future__ import annotations

import pytest

from app.core import config as app_config
from app.core.config import Settings

_ISOLATED_ENV_SETTING_FIELDS: tuple[str, ...] = (
    # Authentication & RBAC (avoid host .env credentials breaking unconfigured-auth tests)
    "AUTH_PROVIDER_MODE",
    "AUTH_JWT_SECRET",
    "AUTH_JWT_ISSUER",
    "AUTH_JWT_AUDIENCE",
    "AUTH_ACCESS_TOKEN_EXPIRE_SECONDS",
    "AUTH_REFRESH_TOKEN_EXPIRE_SECONDS",
    "AUTH_MAX_FAILED_LOGIN_ATTEMPTS",
    "AUTH_LOCKOUT_SECONDS",
    "AUTH_BOOTSTRAP_USERS_JSON",
    "AUTH_ENFORCE_EVENT_ROUTES",
    "KAFKA_SENSOR_TENANT_MAP_JSON",
    "KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT",
    # Feature-gated Phase 2/3 runtime toggles (remain False unless explicitly enabled per test)
    "DETERMINISTIC_ALERT_BRIDGE_ENABLED",
    "SIGMA_DETECTION_ENABLED",
    "WEEK7_ALERT_ORCHESTRATION_ENABLED",
    "TI_ENABLED",
    "TI_PROVIDERS",
    "TI_FEED_INGESTION_ENABLED",
    "TI_PERSISTENCE_ENABLED",
    "KNOWLEDGE_RAG_ENABLED",
    "KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED",
    "KNOWLEDGE_DOMAIN_MIN_SCORES",
    "KNOWLEDGE_EMBEDDING_PROVIDER",
    "KNOWLEDGE_EMBEDDING_MODEL",
    "KNOWLEDGE_EMBEDDING_DIMENSION",
    "KNOWLEDGE_OLLAMA_NUM_CTX",
    "LLM_ENABLED",
    "LLM_PROVIDER",
    "LLM_MODEL",
    "LLM_BASE_URL",
    "LLM_TIMEOUT_SECONDS",
    "LLM_MAX_TOKENS",
    "LLM_TEMPERATURE",
    "LLM_STRUCTURED_OUTPUT_ENABLED",
    "LLM_MAX_RESPONSE_BYTES",
    "LLM_OLLAMA_KEEP_ALIVE",
    "LLM_OLLAMA_NUM_CTX",
)


@pytest.fixture(autouse=True)
def isolate_test_settings_from_host_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Reset auth and feature-gate settings per test to fail-closed repository defaults
    without altering host infrastructure connection settings (PostgreSQL/Redis/Qdrant/Kafka)
    or mutating the workstation's `.env` file.
    """
    for field_name in _ISOLATED_ENV_SETTING_FIELDS:
        monkeypatch.delenv(field_name, raising=False)

    clean_defaults = Settings(_env_file=None)
    for field_name in _ISOLATED_ENV_SETTING_FIELDS:
        monkeypatch.setattr(
            app_config.settings,
            field_name,
            getattr(clean_defaults, field_name),
        )
