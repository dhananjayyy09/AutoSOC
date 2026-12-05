"""
AutoSOC Alerts package — Week 7 Day 43 proposed contract & pure dedup helpers.

Exports canonical DTOs, status transition helpers, and pure deduplication hash
utilities without triggering database queries, Redis calls, or API route registration.
"""

from app.alerts.dedup_contract import (
    ALERT_DEDUP_REDIS_KEY_PREFIX,
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    UNTRUSTED_HOST_SENTINELS,
    AlertContractValidationError,
    build_alert_dedup_redis_key,
    compute_alert_dedup_bucket,
    compute_alert_dedup_hash,
    format_canonical_utc_iso,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_utc_epoch_seconds,
    resolve_detection_timestamp_strict,
)
from app.alerts.schemas import (
    ALERT_ALLOWED_TRANSITIONS,
    ALERT_CONTRACT_STATUS,
    ALERT_SORT_TO_COLUMN_NAME,
    Alert,
    AlertDedupInput,
    AlertDetailResponse,
    AlertListResponse,
    AlertQueryParams,
    AlertResponse,
    AlertSortFieldEnum,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    AlertStatusUpdateResponse,
    PipelineStatsResponse,
    get_allowed_alert_next_statuses,
    is_valid_alert_transition,
)

__all__ = [
    "ALERT_ALLOWED_TRANSITIONS",
    "ALERT_CONTRACT_STATUS",
    "ALERT_DEDUP_REDIS_KEY_PREFIX",
    "ALERT_SORT_TO_COLUMN_NAME",
    "Alert",
    "AlertContractValidationError",
    "AlertDedupInput",
    "AlertDetailResponse",
    "AlertListResponse",
    "AlertQueryParams",
    "AlertResponse",
    "AlertSortFieldEnum",
    "AlertStatusEnum",
    "AlertStatusUpdateRequest",
    "AlertStatusUpdateResponse",
    "DEFAULT_ALERT_DEDUP_WINDOW_SECONDS",
    "PipelineStatsResponse",
    "UNTRUSTED_HOST_SENTINELS",
    "build_alert_dedup_redis_key",
    "compute_alert_dedup_bucket",
    "compute_alert_dedup_hash",
    "format_canonical_utc_iso",
    "get_allowed_alert_next_statuses",
    "is_valid_alert_transition",
    "normalize_alert_host",
    "normalize_canonical_detector_id",
    "parse_utc_epoch_seconds",
    "resolve_detection_timestamp_strict",
]
