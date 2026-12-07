"""
AutoSOC — Phase 3 Week 8 Day 52:
Bounded, Disabled-by-Default Staged TI & MITRE Feed Ingestion Pipeline + CSV Adapter.

Extends `backend/app/threat_intelligence/` cleanly atop Day 50–51 contracts:
  - `CsvIOCFeedAdapter` & `LocalCuratedFeedAdapter` (curated JSON, MISP JSON, and CSV IOC bundles)
  - `StagedTIIngestionPipeline` gated strictly by `TI_FEED_INGESTION_ENABLED` (default `False`)
  - Structured MITRE ATT&CK JSON and STIX 2.1 Enterprise bundle ingestion
  - Optional bridge into DJ's existing `KnowledgeIngestionService` (`KNOWLEDGE_RAG_ENABLED` gated)
  - Zero live external HTTP calls by default; per-record quarantine; redacted logging
"""

from __future__ import annotations

import asyncio
import csv
from enum import Enum
import hashlib
import io
import json
import logging
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Set, Tuple
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import settings
from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import safe_json_loads, validate_json_nesting_depth
from app.events.validation import has_unsafe_control_chars
from app.mitre.knowledge import (
    MAX_MITRE_BUNDLE_BYTES,
    MitreAttackKnowledgeBase,
    MitreIngestionReport,
)
from app.mitre.knowledge_adapter import (
    MitreKnowledgeBatchIngestSummary,
    MitreToKnowledgeAdapter,
)

if TYPE_CHECKING:
    from app.knowledge.ingestion import KnowledgeIngestionService

_DEFAULT_TENANT_ID = "default"
from app.threat_intelligence._security_utils import (
    normalize_utc_timestamp_strict,
    utc_now_canonical_iso,
)
from app.threat_intelligence.feed_adapter import (
    DEFAULT_FEED_PAGE_LIMIT,
    DEFAULT_FEED_TIMEOUT_SECONDS,
    FeedBatchRequest,
    FeedFailureCategoryEnum,
    FeedIngestionError,
    FeedIngestionReport,
    FeedIngestionStatusEnum,
    JsonIOCFeedAdapter,
    MAX_FEED_PAYLOAD_BYTES,
    MAX_FEED_RECORDS_PER_CALL,
    ThreatIntelKnowledgeIngestionService,
)
from app.threat_intelligence.feed_contracts import (
    ThreatIntelIngestionResult,
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceMetadata,
)
from app.threat_intelligence.knowledge_contracts import (
    APPROVED_TI_SOURCE_BY_ID,
    ThreatIntelSourceStatusDTO,
)

logger = logging.getLogger(__name__)

_MAX_CSV_ROWS = 20_000
_MAX_CSV_CELL_LENGTH = 4096
_FORMULA_PREFIX_RE = re.compile(r"^[=+@\t\r]|^-[A-Za-z=(]")


class CuratedFeedFormatEnum(str, Enum):
    """Supported offline curated feed payload formats."""

    AUTO = "auto"
    JSON = "json"
    MISP_JSON = "misp_json"
    CSV = "csv"


class MitreBundleFormatEnum(str, Enum):
    """Supported offline structured MITRE ATT&CK bundle formats."""

    AUTO = "auto"
    STIX_2_1 = "stix_2_1"
    JSON_RECORDS = "json_records"


class StagedFeedOutcome(BaseModel):
    """Complete result envelope for one gated staged IOC feed ingestion attempt."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    source_id: str
    status: ThreatIntelIngestionStatusEnum
    retryable: bool = False
    failure_category: Optional[FeedFailureCategoryEnum] = None
    batch_quarantined: bool = False
    summary: ThreatIntelIngestionResult
    ioc_report: Optional[FeedIngestionReport] = None
    knowledge_results: List[Any] = Field(default_factory=list)


class StagedMitreIngestionOutcome(BaseModel):
    """Complete result envelope for one gated MITRE ATT&CK STIX/JSON bundle ingestion."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    source_id: str
    status: ThreatIntelIngestionStatusEnum
    retryable: bool = False
    failure_category: Optional[FeedFailureCategoryEnum] = None
    batch_quarantined: bool = False
    bundle_sha256: Optional[str] = None
    summary: ThreatIntelIngestionResult
    mitre_report: Optional[MitreIngestionReport] = None
    knowledge_summary: Optional[MitreKnowledgeBatchIngestSummary] = None


def _split_delimited_tokens(raw: Any, *, max_items: int = 32) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        tokens = [str(x).strip() for x in raw if str(x).strip()]
    else:
        tokens = [tok.strip() for tok in re.split(r"[|;]", str(raw)) if tok.strip()]
    dedup: List[str] = []
    for tok in tokens:
        if tok not in dedup:
            dedup.append(tok)
        if len(dedup) >= max_items:
            break
    return dedup


def _sanitize_csv_text_cell(value: Optional[str], *, field_name: str) -> Optional[str]:
    if value is None:
        return None
    trimmed = value.strip()
    if not trimmed:
        return None
    if len(trimmed) > _MAX_CSV_CELL_LENGTH:
        trimmed = trimmed[:_MAX_CSV_CELL_LENGTH]
    if _FORMULA_PREFIX_RE.match(trimmed):
        raise ValueError(f"CSV field '{field_name}' rejected due to formula prefix")
    return trimmed


class CsvIOCFeedAdapter:
    """
    Bounded offline CSV IOC feed adapter implementing `ThreatIntelFeedAdapterProtocol`.
    Enforces 1 MiB byte limits, UTF-8 / control-byte validation, formula-injection checks,
    per-row fault isolation, pagination slicing, and deterministic batch SHA-256 hashes.
    """

    def __init__(
        self,
        *,
        max_payload_bytes: int = MAX_FEED_PAYLOAD_BYTES,
        max_records_per_call: int = MAX_FEED_RECORDS_PER_CALL,
    ) -> None:
        self.max_payload_bytes = max_payload_bytes
        self.max_records_per_call = max_records_per_call

    def _extract_csv_text(self, payload: Any) -> Tuple[str, Optional[str]]:
        derived_batch_id: Optional[str] = None
        if isinstance(payload, dict):
            if "csv" not in payload or not isinstance(payload["csv"], (str, bytes)):
                raise FeedIngestionError(
                    "CSV dictionary payload must contain string/bytes 'csv' field",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                )
            if payload.get("feed_batch_id"):
                derived_batch_id = str(payload["feed_batch_id"]).strip()[:128] or None
            raw_data = payload["csv"]
        else:
            raw_data = payload

        if isinstance(raw_data, bytes):
            if len(raw_data) > self.max_payload_bytes:
                raise FeedIngestionError(
                    f"CSV payload size {len(raw_data)} exceeds {self.max_payload_bytes} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            try:
                text = raw_data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise FeedIngestionError(
                    f"Malformed UTF-8 in CSV payload: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
        elif isinstance(raw_data, str):
            raw_bytes = raw_data.encode("utf-8", errors="replace")
            if len(raw_bytes) > self.max_payload_bytes:
                raise FeedIngestionError(
                    f"CSV payload size {len(raw_bytes)} exceeds {self.max_payload_bytes} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            text = raw_data
        else:
            raise FeedIngestionError(
                "Unsupported CSV feed payload type",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        if not text.strip():
            raise FeedIngestionError(
                "CSV feed payload is empty",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )
        if has_unsafe_control_chars(text, allow_multiline_tabs=True):
            raise FeedIngestionError(
                "CSV feed payload contains unsafe binary control characters",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )
        return text, derived_batch_id

    @staticmethod
    def _parse_csv_row(
        row: Dict[Any, Any],
        *,
        source_id: str,
    ) -> Dict[str, Any]:
        if None in row:
            return {
                "__parse_error": "Malformed CSV row has extra unmapped columns",
                "value": str(row.get("value") or row.get("indicator") or "")[:64],
            }

        normalized_keys = {
            str(k).strip().lower(): (str(v) if v is not None else "")
            for k, v in row.items()
            if k is not None
        }
        raw_ioc_type = (
            normalized_keys.get("ioc_type") or normalized_keys.get("type") or ""
        ).strip()
        raw_value = (
            normalized_keys.get("value") or normalized_keys.get("indicator") or ""
        ).strip()

        if _FORMULA_PREFIX_RE.match(raw_ioc_type) or _FORMULA_PREFIX_RE.match(raw_value):
            return {
                "ioc_type": raw_ioc_type[:32] or None,
                "value": raw_value[:64] or None,
                "__parse_error": "CSV IOC row rejected due to unsafe formula prefix",
            }
        if not raw_ioc_type or not raw_value:
            return {
                "ioc_type": raw_ioc_type[:32] or None,
                "value": raw_value[:64] or None,
                "__parse_error": "CSV row missing required ioc_type or value",
            }

        try:
            description = _sanitize_csv_text_cell(
                normalized_keys.get("description"), field_name="description"
            )
            evidence_summary = _sanitize_csv_text_cell(
                normalized_keys.get("evidence_summary"), field_name="evidence_summary"
            )
        except ValueError as exc:
            return {
                "ioc_type": raw_ioc_type[:32],
                "value": raw_value[:64],
                "__parse_error": str(exc),
            }

        record: Dict[str, Any] = {
            "ioc_type": raw_ioc_type,
            "value": raw_value,
            "source_id": (normalized_keys.get("source_id") or source_id).strip(),
        }

        if normalized_keys.get("verdict", "").strip():
            record["verdict"] = normalized_keys["verdict"].strip().lower()
        if normalized_keys.get("confidence", "").strip():
            try:
                record["confidence"] = float(normalized_keys["confidence"].strip())
            except ValueError:
                return {
                    "ioc_type": raw_ioc_type[:32],
                    "value": raw_value[:64],
                    "__parse_error": "CSV confidence must be numeric",
                }
        if normalized_keys.get("severity", "").strip():
            raw_sev = normalized_keys["severity"].strip()
            if not raw_sev.isdigit():
                return {
                    "ioc_type": raw_ioc_type[:32],
                    "value": raw_value[:64],
                    "__parse_error": "CSV severity must be an integer between 1 and 5",
                }
            record["severity"] = int(raw_sev)

        if normalized_keys.get("source_name", "").strip():
            record["source_name"] = normalized_keys["source_name"].strip()
        if description is not None:
            record["description"] = description
        if evidence_summary is not None:
            record["evidence_summary"] = evidence_summary
        if normalized_keys.get("tags", "").strip():
            record["tags"] = _split_delimited_tokens(normalized_keys["tags"])
        mitre_raw = (
            normalized_keys.get("related_mitre_techniques")
            or normalized_keys.get("mitre_techniques")
            or ""
        )
        if mitre_raw.strip():
            record["related_mitre_techniques"] = _split_delimited_tokens(mitre_raw)
        for ts_col in ("first_seen", "last_seen", "expires_at", "external_record_id", "reference_url"):
            if normalized_keys.get(ts_col, "").strip():
                record[ts_col] = normalized_keys[ts_col].strip()
        if normalized_keys.get("allow_private_ip_malicious", "").strip().lower() in ("true", "1", "yes"):
            record["allow_private_ip_malicious"] = True
        return record

    async def fetch_and_parse_batch(
        self, request: FeedBatchRequest
    ) -> Tuple[List[Dict[str, Any]], int, bool, str, str]:
        if request.require_live_network:
            raise FeedIngestionError(
                f"Live network TI feed sync blocked/unconfigured for source '{request.source_id}'",
                category=FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED,
                retryable=False,
            )
        if request.payload is None:
            raise FeedIngestionError(
                f"Feed payload missing or source '{request.source_id}' is unconfigured for offline ingestion",
                category=FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED,
                retryable=False,
            )

        csv_text, derived_batch_id = self._extract_csv_text(request.payload)
        reader = csv.DictReader(io.StringIO(csv_text, newline=""))
        if not reader.fieldnames:
            raise FeedIngestionError(
                "CSV feed missing header row",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        headers_lower = {str(h or "").strip().lower() for h in reader.fieldnames}
        if not ({"ioc_type", "type"} & headers_lower) or not ({"value", "indicator"} & headers_lower):
            raise FeedIngestionError(
                "CSV header must include 'ioc_type' (or 'type') and 'value' (or 'indicator')",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        extracted: List[Dict[str, Any]] = []
        for idx, row in enumerate(reader):
            if idx >= _MAX_CSV_ROWS:
                raise FeedIngestionError(
                    f"CSV row count exceeds bounded maximum ({_MAX_CSV_ROWS})",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            extracted.append(self._parse_csv_row(row, source_id=request.source_id))

        total_count = len(extracted)
        effective_limit = min(int(request.limit), self.max_records_per_call)
        effective_offset = int(request.offset)
        sliced = extracted[effective_offset : effective_offset + effective_limit]
        has_more = (effective_offset + len(sliced)) < total_count

        slice_bytes = json.dumps(
            {"source_id": request.source_id, "offset": effective_offset, "records": sliced},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        batch_sha256 = "sha256:" + hashlib.sha256(slice_bytes).hexdigest()
        effective_batch_id = (
            request.feed_batch_id
            or derived_batch_id
            or f"{request.source_id}:{batch_sha256[7:19]}"
        )
        return sliced, total_count, has_more, effective_batch_id, batch_sha256


class LocalCuratedFeedAdapter:
    """
    Format-dispatching offline adapter supporting JSON, MISP JSON, and CSV IOC bundles
    with uniform bounds, timeout, and duplicate hashing.
    """

    def __init__(
        self,
        *,
        max_payload_bytes: int = MAX_FEED_PAYLOAD_BYTES,
        max_records_per_call: int = MAX_FEED_RECORDS_PER_CALL,
    ) -> None:
        self._json = JsonIOCFeedAdapter(
            max_payload_bytes=max_payload_bytes,
            max_records_per_call=max_records_per_call,
        )
        self._csv = CsvIOCFeedAdapter(
            max_payload_bytes=max_payload_bytes,
            max_records_per_call=max_records_per_call,
        )

    @staticmethod
    def _is_csv_payload(payload: Any) -> bool:
        if isinstance(payload, dict) and "csv" in payload:
            return True
        if isinstance(payload, bytes):
            stripped = payload.lstrip()
            return bool(stripped) and not stripped.startswith((b"{", b"["))
        if isinstance(payload, str):
            stripped_s = payload.lstrip()
            return bool(stripped_s) and not stripped_s.startswith(("{", "["))
        return False

    async def fetch_and_parse_batch(
        self, request: FeedBatchRequest
    ) -> Tuple[List[Dict[str, Any]], int, bool, str, str]:
        if self._is_csv_payload(request.payload):
            return await self._csv.fetch_and_parse_batch(request)
        return await self._json.fetch_and_parse_batch(request)


class StagedTIIngestionPipeline:
    """
    Feature-flag gated (`TI_FEED_INGESTION_ENABLED=False` by default) coordinator for:
      1. Bounded curated JSON, MISP JSON, and CSV IOC bundles.
      2. Bounded MITRE ATT&CK JSON and STIX 2.1 Enterprise bundles.
      3. Optional deterministic persistence into DJ's existing `KnowledgeIngestionService`.

    Never executes outbound network requests by default and isolates malformed rows cleanly.
    """

    def __init__(
        self,
        *,
        settings_obj: Optional[Any] = None,
        enabled: Optional[bool] = None,
        ti_service: Optional[ThreatIntelKnowledgeIngestionService] = None,
        knowledge_ingestion: Optional["KnowledgeIngestionService"] = None,
        registered_sources: Sequence[ThreatIntelSourceMetadata] = (),
        max_payload_bytes: int = MAX_FEED_PAYLOAD_BYTES,
        max_records_per_call: int = MAX_FEED_RECORDS_PER_CALL,
    ) -> None:
        self._settings = settings_obj if settings_obj is not None else settings
        self._enabled_override = enabled
        self._max_payload_bytes = max(1, int(max_payload_bytes))
        self._max_records_per_call = max(1, int(max_records_per_call))
        self._has_custom_adapter = (
            ti_service is not None
            and getattr(ti_service, "adapter", None) is not None
            and type(ti_service.adapter) is not JsonIOCFeedAdapter
        )
        self._ti_service = (
            ti_service
            if ti_service is not None
            else ThreatIntelKnowledgeIngestionService(
                adapter=LocalCuratedFeedAdapter(
                    max_payload_bytes=self._max_payload_bytes,
                    max_records_per_call=self._max_records_per_call,
                ),
                load_synthetic_fixtures=False,
            )
        )
        self._knowledge_ingestion = knowledge_ingestion
        self._sources: Dict[str, ThreatIntelSourceMetadata] = {}
        self._seen_mitre_bundle_hashes: Set[str] = set()
        for src in registered_sources:
            self.register_source(src)

    @property
    def enabled(self) -> bool:
        if self._enabled_override is not None:
            return bool(self._enabled_override)
        return bool(getattr(self._settings, "TI_FEED_INGESTION_ENABLED", False))

    @property
    def ti_service(self) -> ThreatIntelKnowledgeIngestionService:
        return self._ti_service

    @property
    def mitre_kb(self) -> MitreAttackKnowledgeBase:
        return self._ti_service.mitre_kb

    def register_source(self, source: ThreatIntelSourceMetadata) -> ThreatIntelSourceMetadata:
        self._sources[source.source_id] = source
        return source

    def list_registered_sources(self) -> List[ThreatIntelSourceMetadata]:
        return [self._sources[k] for k in sorted(self._sources.keys())]

    def get_source_statuses(self) -> List[ThreatIntelSourceStatusDTO]:
        return self._ti_service.get_source_statuses()

    @staticmethod
    def _build_disabled_result(
        *, run_id: str, source_id: str, collected_at: str
    ) -> ThreatIntelIngestionResult:
        return ThreatIntelIngestionResult(
            run_id=run_id,
            source_id=source_id,
            status=ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED,
            collected_at=collected_at,
            records_received=0,
            records_accepted=0,
            records_deduplicated=0,
            records_rejected=0,
            warnings=["TI feed ingestion is disabled (TI_FEED_INGESTION_ENABLED=False)"],
        )

    async def ingest_ioc_bundle(
        self,
        *,
        source_id: str,
        payload: Any = None,
        feed_format: CuratedFeedFormatEnum = CuratedFeedFormatEnum.AUTO,
        feed_batch_id: Optional[str] = None,
        limit: int = DEFAULT_FEED_PAGE_LIMIT,
        offset: int = 0,
        timeout_seconds: float = DEFAULT_FEED_TIMEOUT_SECONDS,
        reject_unknown_mitre: bool = True,
        require_live_network: bool = False,
        ingested_at: Optional[str] = None,
        push_to_knowledge: bool = False,
        tenant_id: str = _DEFAULT_TENANT_ID,
        run_id: Optional[str] = None,
    ) -> StagedFeedOutcome:
        """
        Execute one gated offline IOC ingestion run cleanly under `TI_FEED_INGESTION_ENABLED`.
        """
        eff_run_id = (run_id or f"ti-run-{uuid4().hex[:12]}")[:64]
        canon_source_id = source_id.strip().lower()
        collected_ts = normalize_utc_timestamp_strict(
            ingested_at or utc_now_canonical_iso(), field_name="ingested_at"
        )

        if not self.enabled:
            return StagedFeedOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED,
                summary=self._build_disabled_result(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    collected_at=collected_ts,
                ),
            )

        if feed_format == CuratedFeedFormatEnum.CSV and isinstance(payload, dict) and "csv" not in payload:
            return StagedFeedOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                batch_quarantined=True,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=["CSV format explicitly requested without string/bytes/csv payload"],
                ),
            )

        # Ensure explicit adapter respects format & size bounds while preserving injected custom adapters
        original_adapter = self._ti_service.adapter
        adapter_is_default = type(original_adapter) in (
            JsonIOCFeedAdapter,
            CsvIOCFeedAdapter,
            LocalCuratedFeedAdapter,
        )
        if feed_format == CuratedFeedFormatEnum.CSV:
            if not isinstance(original_adapter, CsvIOCFeedAdapter):
                self._ti_service.adapter = CsvIOCFeedAdapter(
                    max_payload_bytes=self._max_payload_bytes,
                    max_records_per_call=self._max_records_per_call,
                )
        elif feed_format in (CuratedFeedFormatEnum.JSON, CuratedFeedFormatEnum.MISP_JSON):
            if not isinstance(original_adapter, JsonIOCFeedAdapter):
                self._ti_service.adapter = JsonIOCFeedAdapter(
                    max_payload_bytes=self._max_payload_bytes,
                    max_records_per_call=self._max_records_per_call,
                )
        elif adapter_is_default and not self._has_custom_adapter and not isinstance(
            original_adapter, (CsvIOCFeedAdapter, LocalCuratedFeedAdapter)
        ):
            self._ti_service.adapter = LocalCuratedFeedAdapter(
                max_payload_bytes=self._max_payload_bytes,
                max_records_per_call=self._max_records_per_call,
            )

        try:
            req = FeedBatchRequest(
                source_id=canon_source_id,
                feed_batch_id=feed_batch_id,
                payload=payload,
                limit=limit,
                offset=offset,
                timeout_seconds=timeout_seconds,
                reject_unknown_mitre=reject_unknown_mitre,
                require_live_network=require_live_network,
                ingested_at=collected_ts,
            )
            report = await self._ti_service.ingest_batch(req)
        except Exception as exc:
            safe_err = sanitize_log_text(str(exc), max_length=256)
            return StagedFeedOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                batch_quarantined=True,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[safe_err],
                ),
            )
        finally:
            self._ti_service.adapter = original_adapter

        warnings: List[str] = []
        if report.error_message:
            warnings.append(sanitize_log_text(report.error_message, max_length=256))

        if report.status == FeedIngestionStatusEnum.SUCCEEDED:
            out_status = ThreatIntelIngestionStatusEnum.COMPLETED
        elif report.status == FeedIngestionStatusEnum.PARTIAL_SUCCESS:
            out_status = ThreatIntelIngestionStatusEnum.PARTIAL
        elif report.status == FeedIngestionStatusEnum.REJECTED_DUPLICATE_BATCH:
            out_status = ThreatIntelIngestionStatusEnum.COMPLETED
        else:
            out_status = ThreatIntelIngestionStatusEnum.FAILED

        dedup_count = (
            report.total_in_payload
            if report.status == FeedIngestionStatusEnum.REJECTED_DUPLICATE_BATCH
            else report.merged_duplicate_count
        )
        batch_quarantined = report.status in (
            FeedIngestionStatusEnum.FAILED_VALIDATION,
            FeedIngestionStatusEnum.FAILED_TIMEOUT,
            FeedIngestionStatusEnum.FAILED_RATE_LIMITED,
            FeedIngestionStatusEnum.FAILED_UPSTREAM,
            FeedIngestionStatusEnum.UNCONFIGURED,
            FeedIngestionStatusEnum.REJECTED_DUPLICATE_BATCH,
        )

        knowledge_results: List[Any] = []
        if push_to_knowledge and self._knowledge_ingestion is not None and report.records:
            for rec in report.records:
                doc = self._ti_service.to_knowledge_document(rec.ioc_id, tenant_id=tenant_id)
                if doc is not None:
                    k_res = await self._knowledge_ingestion.ingest_document(doc)
                    knowledge_results.append(k_res)

        summary = ThreatIntelIngestionResult(
            run_id=eff_run_id,
            source_id=canon_source_id,
            status=out_status,
            collected_at=collected_ts,
            records_received=report.processed_in_batch or report.total_in_payload,
            records_accepted=max(0, report.accepted_count - report.merged_duplicate_count),
            records_deduplicated=dedup_count,
            records_rejected=report.rejected_count,
            warnings=warnings[:64],
        )
        return StagedFeedOutcome(
            run_id=eff_run_id,
            source_id=canon_source_id,
            status=out_status,
            retryable=report.retryable,
            failure_category=report.failure_category,
            batch_quarantined=batch_quarantined,
            summary=summary,
            ioc_report=report,
            knowledge_results=knowledge_results,
        )

    @staticmethod
    def _parse_and_hash_mitre_payload(payload: Any) -> Tuple[Any, str]:
        if isinstance(payload, bytes):
            if len(payload) > MAX_MITRE_BUNDLE_BYTES:
                raise FeedIngestionError(
                    f"MITRE bundle size {len(payload)} exceeds {MAX_MITRE_BUNDLE_BYTES} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            try:
                parsed = safe_json_loads(payload)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise FeedIngestionError(
                    f"Malformed MITRE JSON/UTF-8 bundle: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
        elif isinstance(payload, str):
            raw_bytes = payload.encode("utf-8", errors="replace")
            if len(raw_bytes) > MAX_MITRE_BUNDLE_BYTES:
                raise FeedIngestionError(
                    f"MITRE bundle size {len(raw_bytes)} exceeds {MAX_MITRE_BUNDLE_BYTES} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            try:
                parsed = safe_json_loads(payload)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise FeedIngestionError(
                    f"Malformed MITRE JSON bundle: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
        elif isinstance(payload, (dict, list)):
            try:
                validate_json_nesting_depth(payload)
                serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                raise FeedIngestionError(
                    f"Invalid or overly nested MITRE bundle: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
            if len(serialized) > MAX_MITRE_BUNDLE_BYTES:
                raise FeedIngestionError(
                    f"MITRE bundle size {len(serialized)} exceeds {MAX_MITRE_BUNDLE_BYTES} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            parsed = payload
        else:
            raise FeedIngestionError(
                "Unsupported MITRE bundle payload type",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        canonical_bytes = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = "sha256:" + hashlib.sha256(canonical_bytes).hexdigest()
        return parsed, digest

    async def ingest_mitre_bundle(
        self,
        *,
        source_id: str = "mitre_attack_enterprise_stix",
        payload: Any = None,
        bundle_format: MitreBundleFormatEnum = MitreBundleFormatEnum.AUTO,
        source_version: Optional[str] = None,
        timeout_seconds: float = DEFAULT_FEED_TIMEOUT_SECONDS,
        ingested_at: Optional[str] = None,
        require_live_network: bool = False,
        push_to_knowledge: bool = False,
        include_tactics: bool = True,
        tenant_id: str = _DEFAULT_TENANT_ID,
        run_id: Optional[str] = None,
    ) -> StagedMitreIngestionOutcome:
        """
        Execute one gated structured MITRE ATT&CK JSON or STIX 2.1 Enterprise bundle
        ingestion run and optionally index validated documents via `KnowledgeIngestionService`.
        """
        eff_run_id = (run_id or f"mitre-run-{uuid4().hex[:12]}")[:64]
        canon_source_id = source_id.strip().lower()
        collected_ts = normalize_utc_timestamp_strict(
            ingested_at or utc_now_canonical_iso(), field_name="ingested_at"
        )

        if not self.enabled:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED,
                summary=self._build_disabled_result(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    collected_at=collected_ts,
                ),
            )

        if require_live_network or payload is None:
            msg = (
                "Live MITRE TAXII sync is disabled by policy"
                if require_live_network
                else "MITRE bundle payload missing"
            )
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED,
                batch_quarantined=True,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[msg],
                ),
            )

        try:
            parsed, bundle_sha = self._parse_and_hash_mitre_payload(payload)
        except FeedIngestionError as exc:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=exc.retryable,
                failure_category=exc.category,
                batch_quarantined=True,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[sanitize_log_text(exc.message, max_length=256)],
                ),
            )
        except Exception as exc:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                batch_quarantined=True,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[sanitize_log_text(f"Malformed MITRE bundle: {exc}", max_length=256)],
                ),
            )

        if bundle_sha in self._seen_mitre_bundle_hashes:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.COMPLETED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_DUPLICATE_BATCH,
                batch_quarantined=True,
                bundle_sha256=bundle_sha,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.COMPLETED,
                    collected_at=collected_ts,
                    records_deduplicated=1,
                    warnings=[f"Duplicate MITRE bundle detected ({bundle_sha[:20]}...)"],
                ),
            )

        before_snapshot = {
            rec.technique_id: (rec.provenance.content_hash, rec.provenance.ingested_at)
            for rec in self.mitre_kb.techniques.values()
        }

        def _run_mitre_ingest() -> MitreIngestionReport:
            is_stix = bundle_format == MitreBundleFormatEnum.STIX_2_1 or (
                bundle_format == MitreBundleFormatEnum.AUTO
                and isinstance(parsed, dict)
                and parsed.get("type") == "bundle"
                and isinstance(parsed.get("objects"), list)
            )
            if is_stix:
                return self.mitre_kb.ingest_stix_bundle(
                    parsed,
                    source_id=canon_source_id,
                    source_version=source_version,
                    ingested_at=collected_ts,
                )
            if isinstance(parsed, dict) and isinstance(parsed.get("techniques"), list):
                raw_records = parsed["techniques"]
            elif isinstance(parsed, list):
                raw_records = parsed
            else:
                raise ValueError(
                    "MITRE JSON payload must be a STIX 2.1 bundle, list, or object containing 'techniques'"
                )
            return self.mitre_kb.ingest_records(
                raw_records,
                source_id=canon_source_id,
                source_version=source_version,
                ingested_at=collected_ts,
            )

        try:
            bounded_timeout = max(0.1, min(60.0, float(timeout_seconds)))
            mitre_report = await asyncio.wait_for(
                asyncio.to_thread(_run_mitre_ingest), timeout=bounded_timeout
            )
        except asyncio.TimeoutError:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=True,
                failure_category=FeedFailureCategoryEnum.RETRYABLE_TIMEOUT,
                batch_quarantined=True,
                bundle_sha256=bundle_sha,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[f"MITRE ingestion timed out after {timeout_seconds}s"],
                ),
            )
        except Exception as exc:
            return StagedMitreIngestionOutcome(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=ThreatIntelIngestionStatusEnum.FAILED,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                batch_quarantined=True,
                bundle_sha256=bundle_sha,
                summary=ThreatIntelIngestionResult(
                    run_id=eff_run_id,
                    source_id=canon_source_id,
                    status=ThreatIntelIngestionStatusEnum.FAILED,
                    collected_at=collected_ts,
                    warnings=[sanitize_log_text(str(exc), max_length=256)],
                ),
            )

        self._seen_mitre_bundle_hashes.add(bundle_sha)

        touched_ids = sorted(
            rec.technique_id
            for rec in self.mitre_kb.techniques.values()
            if before_snapshot.get(rec.technique_id)
            != (rec.provenance.content_hash, rec.provenance.ingested_at)
        )
        accepted = mitre_report.techniques_added + mitre_report.techniques_updated
        quarantined = mitre_report.quarantined_count
        if accepted > 0 and quarantined == 0:
            final_status = ThreatIntelIngestionStatusEnum.COMPLETED
        elif accepted > 0 and quarantined > 0:
            final_status = ThreatIntelIngestionStatusEnum.PARTIAL
        elif quarantined > 0:
            final_status = ThreatIntelIngestionStatusEnum.FAILED
        else:
            final_status = ThreatIntelIngestionStatusEnum.COMPLETED

        knowledge_summary: Optional[MitreKnowledgeBatchIngestSummary] = None
        if push_to_knowledge and self._knowledge_ingestion is not None and accepted > 0:
            adapter = MitreToKnowledgeAdapter(self.mitre_kb)
            knowledge_summary = await adapter.ingest_into_knowledge_service(
                self._knowledge_ingestion,
                include_tactics=include_tactics,
                include_techniques=True,
                include_revoked=False,
                technique_ids=touched_ids or None,
                tenant_id=tenant_id,
            )

        return StagedMitreIngestionOutcome(
            run_id=eff_run_id,
            source_id=canon_source_id,
            status=final_status,
            retryable=False,
            batch_quarantined=(final_status == ThreatIntelIngestionStatusEnum.FAILED),
            bundle_sha256=bundle_sha,
            summary=ThreatIntelIngestionResult(
                run_id=eff_run_id,
                source_id=canon_source_id,
                status=final_status,
                collected_at=collected_ts,
                records_received=mitre_report.total_processed,
                records_accepted=accepted,
                records_deduplicated=0,
                records_rejected=quarantined,
                warnings=[
                    sanitize_log_text(
                        f"{q.reason} ({q.external_id or q.stix_id or q.record_index})",
                        max_length=256,
                    )
                    for q in mitre_report.quarantined_records[:16]
                ],
            ),
            mitre_report=mitre_report,
            knowledge_summary=knowledge_summary,
        )
