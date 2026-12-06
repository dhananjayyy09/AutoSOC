"""
Re-export module for AutoSOC Phase 3 threat-intelligence sanitization helpers.
Authoritative implementation lives in `app.core.threat_sanitization` to keep the
package dependency graph strictly acyclic (`core` <- `mitre` <- `threat_intelligence`).
"""

from app.core.threat_sanitization import (
    MAX_REFERENCE_URL_LENGTH,
    MAX_TAG_LENGTH,
    MAX_UNTRUSTED_TEXT_LENGTH,
    UntrustedTextFlags,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_markdown_text,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
    validate_curated_reference_url,
    validate_http_reference_url,
)

__all__ = [
    "MAX_REFERENCE_URL_LENGTH",
    "MAX_TAG_LENGTH",
    "MAX_UNTRUSTED_TEXT_LENGTH",
    "UntrustedTextFlags",
    "normalize_tag_list",
    "normalize_utc_timestamp_strict",
    "sanitize_untrusted_markdown_text",
    "sanitize_untrusted_threat_text",
    "utc_now_canonical_iso",
    "validate_curated_reference_url",
    "validate_http_reference_url",
]
