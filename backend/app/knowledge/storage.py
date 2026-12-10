"""
AutoSOC — Phase 3 Week 8 Day 51 Qdrant Knowledge Vector Store.

Manages collection initialization, explicit dimension/distance parity checks,
bounded batch upserts, duplicate-document lookup, and filtered similarity search
against Qdrant (`qdrant-client==1.6.2`) using bounded timeouts and clean error
classification without breaking `QdrantService` diagnostics.
"""

from __future__ import annotations

import asyncio
import logging
import math
from typing import Any, Dict, List, NoReturn, Optional, Sequence, Set, Tuple

import httpx
from pydantic import BaseModel, ConfigDict, Field
from qdrant_client.http import models as qm
from qdrant_client.http.exceptions import ResponseHandlingException, UnexpectedResponse

from app.core.config import settings
from app.core.diagnostics import is_timeout_exception, iter_exception_chain
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    DEFAULT_TENANT_ID,
    EmbeddingDistanceEnum,
    KnowledgeChunk,
    KnowledgeCollectionDiagnostics,
    KnowledgeCollectionMismatchError,
    KnowledgeCollectionStatus,
    KnowledgeCollectionsOverview,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDomainEnum,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGRetrievedChunk,
    RetrievalChunkContextMetadata,
    _validate_strict_int,
    find_forbidden_knowledge_key,
    validate_strict_tenant_id,
)
from app.knowledge.embeddings import validate_embedding_vectors
from app.services.qdrant_client import QdrantService, qdrant_service
from app.threat_intelligence.provider_contract import _scrub_secret_text

logger = logging.getLogger(__name__)

MAX_QDRANT_SCROLL_DOCUMENTS = 500
MAX_QDRANT_SCROLL_POINTS = 5000
DEFAULT_SCROLL_PAGE_LIMIT = 256


class QdrantMetadataScrollDiagnostics(BaseModel):
    """Explicit bounded pagination diagnostic emitted for Qdrant metadata scrolls."""

    model_config = ConfigDict(extra="forbid")

    scanned_points: int = Field(default=0, ge=0)
    pages_fetched: int = Field(default=0, ge=0)
    unique_documents: int = Field(default=0, ge=0)
    truncated: bool = False
    truncation_reason: Optional[str] = None
    diagnostic_code: str = Field(default="qdrant_scroll_complete", min_length=1, max_length=64)
    next_offset_present: bool = False
    incomplete: bool = False


class QdrantMetadataScrollResult(BaseModel):
    """Structured result + pagination diagnostics for bounded Qdrant metadata scrolls."""

    model_config = ConfigDict(extra="forbid")

    docs_tags: Dict[str, Dict[str, List[str]]] = Field(default_factory=dict)
    doc_tenants: Dict[str, Optional[str]] = Field(default_factory=dict)
    diagnostics: QdrantMetadataScrollDiagnostics


def _extract_valid_payload_tenant(payload: Dict[str, Any]) -> Optional[str]:
    """Extract and validate payload tenant_id without silently defaulting missing values."""
    if "tenant_id" not in payload or payload.get("tenant_id") is None:
        return None
    return validate_strict_tenant_id(payload.get("tenant_id"), allow_none=False)


def _validate_scroll_cursor(
    next_offset: Any,
    *,
    previous_cursor: Any,
    seen_cursors: Set[str],
) -> Any:
    """Validate Qdrant scroll cursor token and reject repeated or malformed cursors."""
    if next_offset is None:
        return None
    if isinstance(next_offset, bool):
        raise KnowledgeValidationError("Malformed Qdrant scroll cursor: boolean is invalid")
    if isinstance(next_offset, int):
        if next_offset < 0:
            raise KnowledgeValidationError(
                "Malformed Qdrant scroll cursor: negative integer offset"
            )
        cursor_key = f"int:{next_offset}"
    elif isinstance(next_offset, str):
        if (
            not next_offset.strip()
            or len(next_offset) > 128
            or ".." in next_offset
            or any(ch.isspace() for ch in next_offset)
            or has_unsafe_control_chars(next_offset)
        ):
            raise KnowledgeValidationError("Malformed Qdrant scroll cursor string")
        cursor_key = f"str:{next_offset}"
    else:
        raise KnowledgeValidationError(
            f"Unsupported Qdrant scroll cursor type: {type(next_offset).__name__}"
        )

    if next_offset == previous_cursor or cursor_key in seen_cursors:
        raise KnowledgeValidationError(
            "Repeated Qdrant scroll cursor detected; aborting pagination loop"
        )
    seen_cursors.add(cursor_key)
    return next_offset

_DISTANCE_MAP = {
    EmbeddingDistanceEnum.COSINE: qm.Distance.COSINE,
    EmbeddingDistanceEnum.DOT: qm.Distance.DOT,
    EmbeddingDistanceEnum.EUCLID: qm.Distance.EUCLID,
}


def _parse_int_field(raw: Any, *, field_name: str, require_positive: bool = False) -> Optional[int]:
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise KnowledgeValidationError(f"Malformed Qdrant {field_name}: boolean not allowed")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise KnowledgeValidationError(f"Malformed Qdrant {field_name}: expected integer") from exc
    if require_positive and val <= 0:
        raise KnowledgeValidationError(f"Malformed Qdrant {field_name}: must be positive")
    if not require_positive and val < 0:
        raise KnowledgeValidationError(f"Malformed Qdrant {field_name}: must be non-negative")
    return val


def _extract_vector_params(collection_info: Any) -> Tuple[Optional[int], Optional[str], Optional[int]]:
    """Inspect Qdrant CollectionInfo vector size, distance, and points count across SDK/HTTP."""
    if isinstance(collection_info, dict):
        res = collection_info.get("result")
        if not isinstance(res, dict):
            raise KnowledgeValidationError("Malformed Qdrant collection payload: missing 'result' object")
        cfg = res.get("config")
        params = cfg.get("params") if isinstance(cfg, dict) else None
        vectors = params.get("vectors") if isinstance(params, dict) else None
        if not isinstance(vectors, dict):
            raise KnowledgeValidationError("Malformed Qdrant collection payload: invalid vectors schema")
        size = _parse_int_field(vectors.get("size"), field_name="vector_size", require_positive=True)
        raw_dist = vectors.get("distance")
        dist = str(raw_dist) if isinstance(raw_dist, str) and raw_dist.strip() else None
        if raw_dist is not None and dist is None:
            raise KnowledgeValidationError("Malformed Qdrant distance value")
        points_cnt = _parse_int_field(res.get("points_count"), field_name="points_count", require_positive=False)
        return size, dist, points_cnt
    cfg = getattr(collection_info, "config", None)
    params = getattr(cfg, "params", None) if cfg is not None else None
    vectors = getattr(params, "vectors", None) if params is not None else None
    if vectors is None:
        return None, None, None
    size_raw = getattr(vectors, "size", None)
    dist_raw = getattr(vectors, "distance", None)
    if size_raw is None and isinstance(vectors, dict):
        size_raw = vectors.get("size")
        dist_raw = vectors.get("distance")
    dist_val = getattr(dist_raw, "value", dist_raw)
    size = _parse_int_field(size_raw, field_name="vector_size", require_positive=True)
    dist = str(dist_val) if dist_val is not None and str(dist_val).strip() else None
    points_cnt = _parse_int_field(
        getattr(collection_info, "points_count", None),
        field_name="points_count",
        require_positive=False,
    )
    return size, dist, points_cnt


def _build_qdrant_filter(filters: Optional[RAGMetadataFilter]) -> Optional[qm.Filter]:
    effective = filters if filters is not None else RAGMetadataFilter()
    must: List[qm.FieldCondition] = []
    target_domains = [d.value for d in effective.effective_domains()]
    if len(target_domains) == 1:
        must.append(
            qm.FieldCondition(key="domain", match=qm.MatchValue(value=target_domains[0]))
        )
    elif len(target_domains) > 1:
        must.append(
            qm.FieldCondition(key="domain", match=qm.MatchAny(any=target_domains))
        )
    if effective.source_id:
        must.append(
            qm.FieldCondition(key="source_id", match=qm.MatchValue(value=effective.source_id))
        )
    if effective.tenant_id:
        must.append(
            qm.FieldCondition(key="tenant_id", match=qm.MatchValue(value=effective.tenant_id))
        )
    if effective.document_id:
        must.append(
            qm.FieldCondition(key="document_id", match=qm.MatchValue(value=effective.document_id))
        )
    if effective.mitre_technique:
        must.append(
            qm.FieldCondition(
                key="mitre_techniques",
                match=qm.MatchValue(value=effective.mitre_technique),
            )
        )
    if effective.mitre_tactic:
        must.append(
            qm.FieldCondition(
                key="mitre_tactics",
                match=qm.MatchValue(value=effective.mitre_tactic),
            )
        )
    if effective.ioc_ref:
        ioc_candidates = list(
            dict.fromkeys([effective.ioc_ref, effective.ioc_ref.lower(), effective.ioc_ref.upper()])
        )
        must.append(
            qm.FieldCondition(
                key="ioc_refs",
                match=(
                    qm.MatchValue(value=ioc_candidates[0])
                    if len(ioc_candidates) == 1
                    else qm.MatchAny(any=ioc_candidates)
                ),
            )
        )
    if effective.ioc_type:
        must.append(
            qm.FieldCondition(
                key="ioc_type",
                match=qm.MatchValue(value=effective.ioc_type),
            )
        )
    if effective.verdict:
        must.append(
            qm.FieldCondition(
                key="verdict",
                match=qm.MatchValue(value=effective.verdict),
            )
        )
    if effective.exclude_expired:
        must.append(
            qm.FieldCondition(key="is_expired", match=qm.MatchValue(value=False))
        )
    if effective.exclude_revoked:
        must.append(
            qm.FieldCondition(key="revoked", match=qm.MatchValue(value=False))
        )
    if effective.exclude_untrusted:
        must.append(
            qm.FieldCondition(key="is_untrusted_data", match=qm.MatchValue(value=False))
        )
    return qm.Filter(must=must) if must else None


def _is_qdrant_timeout(exc: BaseException) -> bool:
    """Detect direct or SDK-wrapped HTTP/asyncio timeout exceptions without retrying."""
    return is_timeout_exception(exc) or any(
        isinstance(item, httpx.TimeoutException) for item in iter_exception_chain(exc)
    )


def _raise_qdrant_operation_error(
    operation: str, timeout: float, exc: BaseException
) -> NoReturn:
    """Map Qdrant operation errors cleanly to timeout or unavailable storage exceptions."""
    if _is_qdrant_timeout(exc):
        raise KnowledgeStorageTimeoutError(
            f"Qdrant {operation} timed out after {timeout:.1f}s"
        ) from exc
    raise KnowledgeStorageUnavailableError(
        f"Qdrant {operation} failed ({type(exc).__name__})"
    ) from exc


class QdrantKnowledgeStore:
    """Bounded vector collection manager and RAG storage adapter backed by QdrantService."""

    def __init__(
        self,
        *,
        qdrant_svc: Optional[QdrantService] = None,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        self._qdrant = qdrant_svc if qdrant_svc is not None else qdrant_service
        self._default_timeout = float(
            timeout_seconds
            if timeout_seconds is not None
            else settings.KNOWLEDGE_QDRANT_TIMEOUT_SECONDS
        )
        self.last_scroll_diagnostics: Optional[QdrantMetadataScrollDiagnostics] = None

    def _effective_timeout(self, timeout_seconds: Optional[float]) -> float:
        raw = timeout_seconds if timeout_seconds is not None else self._default_timeout
        return max(0.1, min(60.0, float(raw)))

    def _require_client(self) -> Any:
        client = getattr(self._qdrant, "client", None)
        if client is None:
            raise KnowledgeStorageUnavailableError("Qdrant client is not initialized")
        return client

    async def _inspect_collection_info(
        self, client: Any, collection_name: str, *, timeout: float
    ) -> Tuple[Optional[int], Optional[str], Optional[int]]:
        """
        Inspect collection vector size & distance via Qdrant SDK, falling back to direct
        REST JSON only when older qdrant-client Pydantic models reject extra server fields.
        """
        try:
            info = await asyncio.wait_for(
                client.get_collection(collection_name=collection_name),
                timeout=timeout,
            )
            return _extract_vector_params(info)
        except ResponseHandlingException as exc:
            if _is_qdrant_timeout(exc) or any(
                isinstance(item, (httpx.HTTPError, OSError, ConnectionError))
                for item in iter_exception_chain(exc)
            ):
                raise
            rest_uri = getattr(getattr(client, "_client", None), "rest_uri", None)
            base_url = (
                str(rest_uri).rstrip("/")
                if rest_uri
                else f"http://{settings.QDRANT_HOST}:{settings.QDRANT_PORT}"
            )
            async with httpx.AsyncClient(timeout=timeout) as http_client:
                resp = await http_client.get(f"{base_url}/collections/{collection_name}")
                resp.raise_for_status()
                try:
                    payload = resp.json()
                except ValueError as json_exc:
                    raise KnowledgeValidationError("Malformed JSON returned by Qdrant /collections") from json_exc
                return _extract_vector_params(payload)

    def _resolve_read_only_client_state(
        self,
        *,
        cfg_obj: Any,
        enabled_override: Optional[bool],
    ) -> Tuple[Optional[KnowledgeDiagnosticsStateEnum], str, str, Any, bool]:
        """
        Determine disabled / unconfigured / unavailable / ready state before touching Qdrant.
        """
        rag_enabled = (
            bool(enabled_override)
            if enabled_override is not None
            else bool(getattr(cfg_obj, "KNOWLEDGE_RAG_ENABLED", False))
        )
        if not rag_enabled:
            return (
                KnowledgeDiagnosticsStateEnum.DISABLED,
                "rag_disabled",
                "Knowledge RAG diagnostics disabled (KNOWLEDGE_RAG_ENABLED=False)",
                None,
                False,
            )
        host = str(getattr(cfg_obj, "QDRANT_HOST", "") or "").strip()
        port_raw = getattr(cfg_obj, "QDRANT_PORT", 0)
        port = int(port_raw) if isinstance(port_raw, int) and not isinstance(port_raw, bool) else 0
        if self._qdrant is None or not host or port <= 0 or port > 65535:
            return (
                KnowledgeDiagnosticsStateEnum.UNCONFIGURED,
                "qdrant_unconfigured",
                "Qdrant host or port is not configured",
                None,
                True,
            )
        client = getattr(self._qdrant, "client", None)
        if client is None:
            diag = getattr(self._qdrant, "diagnostics", None)
            last_cat = diag.get("last_error_category") if isinstance(diag, dict) else None
            consec = int(diag.get("consecutive_failures") or 0) if isinstance(diag, dict) else 0
            if consec > 0 or last_cat in (
                "dependency_connection_error",
                "dependency_timeout",
                "unexpected_internal_error",
            ):
                return (
                    KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                    "qdrant_unavailable",
                    "Qdrant client failed to connect or service is unreachable",
                    None,
                    True,
                )
            return (
                KnowledgeDiagnosticsStateEnum.UNCONFIGURED,
                "qdrant_client_uninitialized",
                "Qdrant service client is uninitialized",
                None,
                True,
            )
        return None, "ok", "", client, True

    async def get_collection_status(
        self,
        config: Optional[QdrantCollectionConfig] = None,
        *,
        settings_obj: Optional[Any] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: Optional[float] = None,
    ) -> KnowledgeCollectionDiagnostics:
        """
        Inspect one Qdrant collection cleanly without side effects (never creates,
        upserts, or deletes collections or vectors; never returns vectors or payloads).
        """
        cfg_obj = settings_obj if settings_obj is not None else settings
        target = config or QdrantCollectionConfig(
            collection_name=str(getattr(cfg_obj, "KNOWLEDGE_QDRANT_COLLECTION", "autosoc_knowledge_v1")),
            vector_size=int(getattr(cfg_obj, "KNOWLEDGE_EMBEDDING_DIMENSION", 384)),
            collection_version=str(getattr(cfg_obj, "KNOWLEDGE_COLLECTION_VERSION", "1.0.0")),
        )
        pre_state, pre_code, pre_msg, client, rag_enabled = self._resolve_read_only_client_state(
            cfg_obj=cfg_obj,
            enabled_override=enabled,
        )
        if pre_state is not None:
            raw_provider = str(getattr(cfg_obj, "KNOWLEDGE_EMBEDDING_PROVIDER", "") or "").strip().lower() or None
            return KnowledgeCollectionDiagnostics(
                state=pre_state,
                diagnostic_code=pre_code,
                rag_enabled=rag_enabled,
                collection_name=target.collection_name,
                exists=None,
                expected_vector_size=target.vector_size,
                expected_distance=target.distance,
                collection_version=target.collection_version,
                message=pre_msg,
                embedding_provider=raw_provider,
            )

        timeout = self._effective_timeout(timeout_seconds)
        try:
            collections_resp = await asyncio.wait_for(
                client.get_collections(), timeout=timeout
            )
            collections_raw = getattr(collections_resp, "collections", None)
            if not isinstance(collections_raw, (list, tuple)):
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                    diagnostic_code="malformed_server_response",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=None,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    collection_version=target.collection_version,
                    message="Malformed Qdrant get_collections response structure",
                )
            existing_names = {
                getattr(c, "name", "")
                for c in collections_raw
                if isinstance(getattr(c, "name", None), str)
            }
            if target.collection_name not in existing_names:
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.MISSING,
                    diagnostic_code="collection_missing",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=False,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    collection_version=target.collection_version,
                    message=f"Collection '{target.collection_name}' does not exist in Qdrant",
                )

            actual_size, actual_dist, points_cnt = await self._inspect_collection_info(
                client, target.collection_name, timeout=timeout
            )
            valid_distances = {"cosine", "dot", "euclid"}
            if (
                actual_size is None
                or actual_dist is None
                or actual_dist.lower() not in valid_distances
            ):
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.MISMATCH,
                    diagnostic_code="malformed_server_response",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=True,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    actual_vector_size=actual_size,
                    actual_distance=actual_dist,
                    points_count=points_cnt,
                    collection_version=target.collection_version,
                    message="Collection exists but server returned incomplete/malformed vector metadata",
                )

            if actual_size != target.vector_size:
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.MISMATCH,
                    diagnostic_code="vector_dimension_mismatch",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=True,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    actual_vector_size=actual_size,
                    actual_distance=actual_dist,
                    points_count=points_cnt,
                    collection_version=target.collection_version,
                    message=(
                        f"Dimension mismatch: expected {target.vector_size}, found {actual_size}"
                    ),
                )

            if actual_dist.lower() != target.distance.value.lower():
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.MISMATCH,
                    diagnostic_code="distance_metric_mismatch",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=True,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    actual_vector_size=actual_size,
                    actual_distance=actual_dist,
                    points_count=points_cnt,
                    collection_version=target.collection_version,
                    message=(
                        f"Distance mismatch: expected {target.distance.value}, found {actual_dist}"
                    ),
                )

            return KnowledgeCollectionDiagnostics(
                state=KnowledgeDiagnosticsStateEnum.HEALTHY,
                diagnostic_code="ok",
                rag_enabled=True,
                collection_name=target.collection_name,
                exists=True,
                expected_vector_size=target.vector_size,
                expected_distance=target.distance,
                actual_vector_size=actual_size,
                actual_distance=actual_dist,
                points_count=points_cnt,
                collection_version=target.collection_version,
                message="Collection healthy and vector parameters match configuration",
            )
        except (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException, KnowledgeStorageTimeoutError):
            return KnowledgeCollectionDiagnostics(
                state=KnowledgeDiagnosticsStateEnum.TIMEOUT,
                diagnostic_code="qdrant_timeout",
                rag_enabled=True,
                collection_name=target.collection_name,
                exists=None,
                expected_vector_size=target.vector_size,
                expected_distance=target.distance,
                collection_version=target.collection_version,
                message=f"Qdrant collection diagnostics timed out after {timeout:.1f}s",
            )
        except KnowledgeValidationError as exc:
            return KnowledgeCollectionDiagnostics(
                state=KnowledgeDiagnosticsStateEnum.MISMATCH,
                diagnostic_code="malformed_server_response",
                rag_enabled=True,
                collection_name=target.collection_name,
                exists=True,
                expected_vector_size=target.vector_size,
                expected_distance=target.distance,
                collection_version=target.collection_version,
                message=_scrub_secret_text(str(exc))[:256],
            )
        except (ResponseHandlingException, UnexpectedResponse, httpx.HTTPError, OSError, ConnectionError) as exc:
            if _is_qdrant_timeout(exc):
                return KnowledgeCollectionDiagnostics(
                    state=KnowledgeDiagnosticsStateEnum.TIMEOUT,
                    diagnostic_code="qdrant_timeout",
                    rag_enabled=True,
                    collection_name=target.collection_name,
                    exists=None,
                    expected_vector_size=target.vector_size,
                    expected_distance=target.distance,
                    collection_version=target.collection_version,
                    message=f"Qdrant collection diagnostics timed out after {timeout:.1f}s",
                )
            return KnowledgeCollectionDiagnostics(
                state=KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                diagnostic_code="qdrant_unavailable",
                rag_enabled=True,
                collection_name=target.collection_name,
                exists=None,
                expected_vector_size=target.vector_size,
                expected_distance=target.distance,
                collection_version=target.collection_version,
                message=_scrub_secret_text(f"Qdrant diagnostics unavailable ({type(exc).__name__})"),
            )

    async def list_knowledge_collections(
        self,
        *,
        expected_configs: Sequence[QdrantCollectionConfig] = (),
        settings_obj: Optional[Any] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: Optional[float] = None,
    ) -> KnowledgeCollectionsOverview:
        """
        List sanitized Qdrant collection names read-only and optionally check expected
        collection configurations without ever creating collections or reading payloads.
        """
        cfg_obj = settings_obj if settings_obj is not None else settings
        pre_state, pre_code, pre_msg, client, rag_enabled = self._resolve_read_only_client_state(
            cfg_obj=cfg_obj,
            enabled_override=enabled,
        )
        raw_provider = str(getattr(cfg_obj, "KNOWLEDGE_EMBEDDING_PROVIDER", "") or "").strip().lower() or None
        if pre_state is not None:
            return KnowledgeCollectionsOverview(
                state=pre_state,
                diagnostic_code=pre_code,
                rag_enabled=rag_enabled,
                collection_names=[],
                collection_count=0,
                collections=[],
                message=pre_msg,
                embedding_provider=raw_provider,
            )

        timeout = self._effective_timeout(timeout_seconds)
        try:
            collections_resp = await asyncio.wait_for(
                client.get_collections(), timeout=timeout
            )
            collections_raw = getattr(collections_resp, "collections", None)
            if not isinstance(collections_raw, (list, tuple)):
                return KnowledgeCollectionsOverview(
                    state=KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                    diagnostic_code="malformed_server_response",
                    rag_enabled=True,
                    collection_names=[],
                    collection_count=0,
                    collections=[],
                    message="Malformed Qdrant get_collections response structure",
                )
            names = sorted(
                {
                    str(getattr(c, "name", "")).strip()
                    for c in collections_raw
                    if isinstance(getattr(c, "name", None), str)
                    and getattr(c, "name", "").strip()
                    and not has_unsafe_control_chars(str(getattr(c, "name", "")))
                }
            )
        except (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException, KnowledgeStorageTimeoutError):
            return KnowledgeCollectionsOverview(
                state=KnowledgeDiagnosticsStateEnum.TIMEOUT,
                diagnostic_code="qdrant_timeout",
                rag_enabled=True,
                collection_names=[],
                collection_count=0,
                collections=[],
                message=f"Qdrant list collections timed out after {timeout:.1f}s",
            )
        except (ResponseHandlingException, UnexpectedResponse, httpx.HTTPError, OSError, ConnectionError) as exc:
            if _is_qdrant_timeout(exc):
                return KnowledgeCollectionsOverview(
                    state=KnowledgeDiagnosticsStateEnum.TIMEOUT,
                    diagnostic_code="qdrant_timeout",
                    rag_enabled=True,
                    collection_names=[],
                    collection_count=0,
                    collections=[],
                    message=f"Qdrant list collections timed out after {timeout:.1f}s",
                )
            return KnowledgeCollectionsOverview(
                state=KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                diagnostic_code="qdrant_unavailable",
                rag_enabled=True,
                collection_names=[],
                collection_count=0,
                collections=[],
                message=_scrub_secret_text(f"Qdrant list collections unavailable ({type(exc).__name__})"),
            )

        statuses: List[KnowledgeCollectionDiagnostics] = []
        for expected in expected_configs:
            statuses.append(
                await self.get_collection_status(
                    expected,
                    settings_obj=cfg_obj,
                    enabled=True,
                    timeout_seconds=timeout,
                )
            )

        overall_state = KnowledgeDiagnosticsStateEnum.HEALTHY
        overall_code = "ok"
        if statuses:
            priority = (
                KnowledgeDiagnosticsStateEnum.TIMEOUT,
                KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
                KnowledgeDiagnosticsStateEnum.MISMATCH,
                KnowledgeDiagnosticsStateEnum.MISSING,
            )
            for candidate_state in priority:
                matched = next((s for s in statuses if s.state == candidate_state), None)
                if matched is not None:
                    overall_state = matched.state
                    overall_code = matched.diagnostic_code
                    break

        return KnowledgeCollectionsOverview(
            state=overall_state,
            diagnostic_code=overall_code,
            rag_enabled=True,
            collection_names=names,
            collection_count=len(names),
            collections=statuses,
            message=f"Found {len(names)} Qdrant collection(s) read-only",
            embedding_provider=raw_provider,
        )

    async def ensure_collection(
        self,
        config: QdrantCollectionConfig,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> KnowledgeCollectionStatus:
        """
        Validate an existing Qdrant collection's vector dimensionality & distance metric,
        or create it when absent. Never silently alters incompatible vector parameters.
        """
        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)
        try:
            collections_resp = await asyncio.wait_for(
                client.get_collections(), timeout=timeout
            )
            existing_names = {
                getattr(c, "name", "")
                for c in (getattr(collections_resp, "collections", None) or [])
            }
            created = False
            if config.collection_name not in existing_names:
                await asyncio.wait_for(
                    client.create_collection(
                        collection_name=config.collection_name,
                        vectors_config=qm.VectorParams(
                            size=config.vector_size,
                            distance=_DISTANCE_MAP[config.distance],
                        ),
                        on_disk_payload=config.on_disk_payload,
                    ),
                    timeout=timeout,
                )
                created = True

            actual_size, actual_dist, points_cnt = await self._inspect_collection_info(
                client, config.collection_name, timeout=timeout
            )
            if actual_size is not None and actual_size != config.vector_size:
                raise KnowledgeCollectionMismatchError(
                    f"Collection '{config.collection_name}' vector size mismatch: "
                    f"expected {config.vector_size}, found {actual_size}"
                )
            expected_dist = config.distance.value.lower()
            if actual_dist is not None and actual_dist.lower() != expected_dist:
                raise KnowledgeCollectionMismatchError(
                    f"Collection '{config.collection_name}' distance mismatch: "
                    f"expected {config.distance.value}, found {actual_dist}"
                )
            return KnowledgeCollectionStatus(
                collection_name=config.collection_name,
                exists=True,
                created=created,
                vector_size=config.vector_size,
                distance=config.distance,
                points_count=points_cnt,
                collection_version=config.collection_version,
            )
        except (
            KnowledgeCollectionMismatchError,
            KnowledgeStorageUnavailableError,
            KnowledgeStorageTimeoutError,
            KnowledgeValidationError,
        ):
            raise
        except Exception as exc:
            _raise_qdrant_operation_error("collection operation", timeout, exc)

    async def has_document_with_sha(
        self,
        config: QdrantCollectionConfig,
        *,
        document_id: str,
        content_sha256: str,
        timeout_seconds: Optional[float] = None,
    ) -> bool:
        """Check cleanly whether the target document & content digest already exist in Qdrant."""
        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)
        dup_filter = qm.Filter(
            must=[
                qm.FieldCondition(key="document_id", match=qm.MatchValue(value=document_id)),
                qm.FieldCondition(key="content_sha256", match=qm.MatchValue(value=content_sha256)),
            ]
        )
        try:
            collections_resp = await asyncio.wait_for(
                client.get_collections(), timeout=timeout
            )
            existing_names = {
                getattr(c, "name", "")
                for c in (getattr(collections_resp, "collections", None) or [])
            }
            if config.collection_name not in existing_names:
                return False
            records, _next_offset = await asyncio.wait_for(
                client.scroll(
                    collection_name=config.collection_name,
                    scroll_filter=dup_filter,
                    limit=1,
                    with_payload=False,
                    with_vectors=False,
                ),
                timeout=timeout,
            )
            return bool(records)
        except Exception as exc:
            _raise_qdrant_operation_error("duplicate check", timeout, exc)

    async def upsert_chunks(
        self,
        config: QdrantCollectionConfig,
        chunks: Sequence[KnowledgeChunk],
        vectors: Sequence[Sequence[float]],
        *,
        max_batch_size: int = 32,
        timeout_seconds: Optional[float] = None,
    ) -> int:
        """Upsert validated chunk points & provenance payloads in bounded Qdrant batches."""
        if not chunks:
            return 0
        validated_vecs = validate_embedding_vectors(
            vectors,
            expected_count=len(chunks),
            expected_dimension=config.vector_size,
        )
        batch_limit = max(1, min(128, int(max_batch_size)))
        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)

        points = []
        for chunk, vec in zip(chunks, validated_vecs):
            payload = chunk.to_qdrant_payload()
            bad_key = find_forbidden_knowledge_key(payload)
            if bad_key is not None:
                raise KnowledgeValidationError(
                    f"Forbidden raw telemetry or credential key blocked before Qdrant upsert: {bad_key}"
                )
            points.append(
                qm.PointStruct(
                    id=chunk.chunk_id,
                    vector=vec,
                    payload=payload,
                )
            )

        upserted = 0
        try:
            for offset in range(0, len(points), batch_limit):
                batch = points[offset : offset + batch_limit]
                await asyncio.wait_for(
                    client.upsert(
                        collection_name=config.collection_name,
                        points=batch,
                        wait=True,
                    ),
                    timeout=timeout,
                )
                upserted += len(batch)
            return upserted
        except Exception as exc:
            _raise_qdrant_operation_error("upsert", timeout, exc)

    async def search_chunks(
        self,
        config: QdrantCollectionConfig,
        query_vector: Sequence[float],
        *,
        top_k: int = 5,
        min_score: Optional[float] = None,
        filters: Optional[RAGMetadataFilter] = None,
        timeout_seconds: Optional[float] = None,
    ) -> List[RAGRetrievedChunk]:
        """Run bounded filtered similarity search and map payload back with provenance."""
        validated = validate_embedding_vectors(
            [query_vector],
            expected_count=1,
            expected_dimension=config.vector_size,
        )
        if isinstance(top_k, bool) or not isinstance(top_k, int):
            raise KnowledgeValidationError("top_k must be an integer")
        if min_score is not None:
            if (
                isinstance(min_score, bool)
                or not isinstance(min_score, (int, float))
                or math.isnan(float(min_score))
                or math.isinf(float(min_score))
                or float(min_score) < 0.0
                or float(min_score) > 1.0
            ):
                raise KnowledgeValidationError("min_score must be a finite float in [0.0, 1.0]")
        bounded_k = max(1, min(50, top_k))
        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)
        qdrant_filter = _build_qdrant_filter(filters)
        effective = filters or RAGMetadataFilter()
        norm_ioc_filter = effective.ioc_ref.strip().lower() if effective.ioc_ref else None

        try:
            hits = await asyncio.wait_for(
                client.search(
                    collection_name=config.collection_name,
                    query_vector=validated[0],
                    query_filter=qdrant_filter,
                    limit=bounded_k,
                    score_threshold=min_score,
                    with_payload=True,
                ),
                timeout=timeout,
            )
        except Exception as exc:
            _raise_qdrant_operation_error("search", timeout, exc)

        results: List[RAGRetrievedChunk] = []
        doc_seen_tenants: Dict[str, Optional[str]] = {}
        allowed_domains = set(effective.effective_domains())
        for point in hits or []:
            payload = getattr(point, "payload", None)
            if not isinstance(payload, dict):
                continue
            bad_key = find_forbidden_knowledge_key(payload)
            if bad_key is not None:
                raise KnowledgeValidationError(
                    f"Forbidden raw telemetry or credential key returned in Qdrant payload: {bad_key}"
                )
            try:
                domain_val = KnowledgeDomainEnum(str(payload.get("domain", "")))
                raw_chunk_index = payload["chunk_index"]
                raw_total_chunks = payload["total_chunks"]
                if (
                    isinstance(raw_chunk_index, bool)
                    or not isinstance(raw_chunk_index, int)
                    or isinstance(raw_total_chunks, bool)
                    or not isinstance(raw_total_chunks, int)
                ):
                    raise ValueError("chunk_index and total_chunks must be strict integers")
                chunk_tenant = _extract_valid_payload_tenant(payload)
                chunk_id_val = str(payload.get("chunk_id") or getattr(point, "id", ""))
                doc_id_val = str(payload["document_id"])
                chunk_text_val = str(payload["text"])
                source_id_val = str(payload["source_id"])
                char_start_val = _validate_strict_int(
                    payload.get("char_start"),
                    field_name="char_start",
                    min_value=0,
                    max_value=10_000_000,
                    allow_none=True,
                )
                char_end_val = _validate_strict_int(
                    payload.get("char_end"),
                    field_name="char_end",
                    min_value=1,
                    max_value=10_000_000,
                    allow_none=True,
                )
                cfg_chunk_size_val = _validate_strict_int(
                    payload.get("configured_chunk_size_chars"),
                    field_name="configured_chunk_size_chars",
                    min_value=100,
                    max_value=4000,
                    allow_none=True,
                )
                cfg_overlap_val = _validate_strict_int(
                    payload.get("configured_chunk_overlap_chars"),
                    field_name="configured_chunk_overlap_chars",
                    min_value=0,
                    max_value=1000,
                    allow_none=True,
                )
                measured_tokens_val = _validate_strict_int(
                    payload.get("measured_token_count"),
                    field_name="measured_token_count",
                    min_value=0,
                    max_value=1_000_000,
                    allow_none=True,
                )
                ctx_window_val = _validate_strict_int(
                    payload.get("model_context_window_tokens"),
                    field_name="model_context_window_tokens",
                    min_value=1,
                    max_value=1_000_000,
                    allow_none=True,
                )
                runtime_num_ctx_val = _validate_strict_int(
                    payload.get("runtime_num_ctx_tokens"),
                    field_name="runtime_num_ctx_tokens",
                    min_value=1,
                    max_value=1_000_000,
                    allow_none=True,
                )
                ctx_meta = RetrievalChunkContextMetadata(
                    source_id=source_id_val,
                    document_id=doc_id_val,
                    chunk_id=chunk_id_val,
                    chunk_index=raw_chunk_index,
                    total_chunks=raw_total_chunks,
                    configured_chunk_size_chars=cfg_chunk_size_val,
                    configured_chunk_overlap_chars=cfg_overlap_val,
                    actual_chunk_chars=len(chunk_text_val),
                    char_start=char_start_val,
                    char_end=char_end_val,
                    measured_token_count=measured_tokens_val,
                    model_context_window_tokens=ctx_window_val,
                    runtime_num_ctx_tokens=runtime_num_ctx_val,
                    document_chunked=raw_total_chunks > 1,
                    retrieval_result_truncated=False,
                )
                chunk = RAGRetrievedChunk(
                    chunk_id=chunk_id_val,
                    document_id=doc_id_val,
                    score=getattr(point, "score", None),
                    text=chunk_text_val,
                    source_id=source_id_val,
                    external_id=payload.get("external_id"),
                    title=str(payload["title"]),
                    domain=domain_val,
                    source_uri=payload.get("source_uri"),
                    tenant_id=chunk_tenant,
                    chunk_index=raw_chunk_index,
                    total_chunks=raw_total_chunks,
                    mitre_tactics=list(payload.get("mitre_tactics") or []),
                    mitre_techniques=list(payload.get("mitre_techniques") or []),
                    ioc_refs=list(payload.get("ioc_refs") or []),
                    tags=list(payload.get("tags") or []),
                    collected_at=str(payload["collected_at"]),
                    source_version=payload.get("source_version"),
                    is_expired=payload.get("is_expired"),
                    revoked=payload.get("revoked"),
                    is_untrusted_data=payload.get("is_untrusted_data"),
                    ioc_type=payload.get("ioc_type"),
                    verdict=payload.get("verdict"),
                    collection_version=str(
                        payload.get("collection_version") or DEFAULT_COLLECTION_VERSION
                    ),
                    context_metadata=ctx_meta,
                )
            except Exception as exc:
                raise KnowledgeValidationError(
                    f"Malformed Qdrant chunk payload returned ({type(exc).__name__})"
                ) from exc

            if chunk.document_id in doc_seen_tenants and doc_seen_tenants[chunk.document_id] != chunk.tenant_id:
                raise KnowledgeValidationError(
                    f"Conflicting tenant_id across chunks for document '{chunk.document_id}'"
                )
            doc_seen_tenants[chunk.document_id] = chunk.tenant_id

            if effective.tenant_id is not None and chunk.tenant_id != effective.tenant_id:
                continue
            if allowed_domains and chunk.domain not in allowed_domains:
                continue
            if effective.source_id is not None and chunk.source_id.strip().lower() != effective.source_id:
                continue
            if effective.document_id is not None and chunk.document_id != effective.document_id:
                continue
            if (
                effective.mitre_technique is not None
                and effective.mitre_technique not in [t.strip().upper() for t in chunk.mitre_techniques]
            ):
                continue
            if (
                effective.mitre_tactic is not None
                and effective.mitre_tactic not in [t.strip().upper() for t in chunk.mitre_tactics]
            ):
                continue
            if norm_ioc_filter is not None and norm_ioc_filter not in [
                r.strip().lower() for r in chunk.ioc_refs if isinstance(r, str)
            ]:
                continue
            if effective.ioc_type is not None and (chunk.ioc_type or "").strip().lower() != effective.ioc_type:
                continue
            if effective.verdict is not None and (chunk.verdict or "").strip().lower() != effective.verdict:
                continue
            if min_score is not None and chunk.score < float(min_score):
                continue
            if effective.exclude_expired and chunk.is_expired is not False:
                continue
            if effective.exclude_revoked and chunk.revoked is not False:
                continue
            if effective.exclude_untrusted and chunk.is_untrusted_data is not False:
                continue
            results.append(chunk)

        results.sort(key=lambda c: (-c.score, c.document_id, c.chunk_index, c.chunk_id))
        deduped_results: List[RAGRetrievedChunk] = []
        seen_chunk_ids: Set[str] = set()
        for chunk in results:
            if chunk.chunk_id in seen_chunk_ids:
                continue
            seen_chunk_ids.add(chunk.chunk_id)
            deduped_results.append(chunk)
            if len(deduped_results) >= bounded_k:
                break
        return deduped_results

    async def scroll_document_metadata_by_filters(
        self,
        config: QdrantCollectionConfig,
        *,
        filters: RAGMetadataFilter,
        max_points: int = 2000,
        max_documents: int = MAX_QDRANT_SCROLL_DOCUMENTS,
        page_size: int = DEFAULT_SCROLL_PAGE_LIMIT,
        timeout_seconds: Optional[float] = None,
    ) -> QdrantMetadataScrollResult:
        """
        Read-only bounded Qdrant scroll returning matching `document_id` metadata,
        per-document tenant_ids, and explicit non-silent pagination diagnostics.
        """
        if isinstance(max_points, bool) or not isinstance(max_points, int) or max_points < 1:
            raise KnowledgeValidationError("max_points must be a positive integer")
        if (
            isinstance(max_documents, bool)
            or not isinstance(max_documents, int)
            or max_documents < 1
        ):
            raise KnowledgeValidationError("max_documents must be a positive integer")
        if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size < 1:
            raise KnowledgeValidationError("page_size must be a positive integer")

        bounded_max = min(max_points, MAX_QDRANT_SCROLL_POINTS)
        bounded_max_docs = min(max_documents, MAX_QDRANT_SCROLL_DOCUMENTS)
        bounded_page_size = min(page_size, DEFAULT_SCROLL_PAGE_LIMIT)
        max_pages = max(16, (bounded_max // max(1, min(bounded_page_size, 64))) + 4)

        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)
        qdrant_filter = _build_qdrant_filter(filters)

        try:
            collections_resp = await asyncio.wait_for(
                client.get_collections(), timeout=timeout
            )
            existing_names = {
                getattr(c, "name", "")
                for c in (getattr(collections_resp, "collections", None) or [])
            }
            if config.collection_name not in existing_names:
                raise KnowledgeStorageUnavailableError(
                    f"Collection '{config.collection_name}' does not exist in Qdrant"
                )

            docs_tags: Dict[str, Dict[str, List[str]]] = {}
            doc_tenants: Dict[str, Optional[str]] = {}
            all_seen_doc_tenants: Dict[str, Optional[str]] = {}
            offset_cursor: Any = None
            seen_cursors: Set[str] = set()
            scanned = 0
            pages_fetched = 0
            truncated = False
            incomplete = False
            truncation_reason: Optional[str] = None
            diagnostic_code = "qdrant_scroll_complete"
            last_next_offset: Any = None
            norm_ioc = filters.ioc_ref.strip().lower() if filters.ioc_ref else None
            allowed_domain_values = {d.value for d in filters.effective_domains()}

            while scanned < bounded_max and pages_fetched < max_pages:
                page_limit = min(bounded_page_size, bounded_max - scanned)
                scroll_res = await asyncio.wait_for(
                    client.scroll(
                        collection_name=config.collection_name,
                        scroll_filter=qdrant_filter,
                        limit=page_limit,
                        offset=offset_cursor,
                        with_payload=True,
                        with_vectors=False,
                    ),
                    timeout=timeout,
                )
                if not isinstance(scroll_res, (tuple, list)) or len(scroll_res) != 2:
                    raise KnowledgeValidationError(
                        "Malformed scroll response tuple returned by Qdrant client"
                    )
                records, next_offset = scroll_res
                pages_fetched += 1
                batch = list(records or [])
                last_next_offset = next_offset

                if not batch:
                    if next_offset is not None:
                        raise KnowledgeValidationError(
                            "Qdrant scroll returned empty page with non-null next_offset cursor"
                        )
                    break

                validated_next = _validate_scroll_cursor(
                    next_offset,
                    previous_cursor=offset_cursor,
                    seen_cursors=seen_cursors,
                )
                scanned += len(batch)

                for point in batch:
                    payload = getattr(point, "payload", None)
                    if not isinstance(payload, dict):
                        continue
                    bad_key = find_forbidden_knowledge_key(payload)
                    if bad_key is not None:
                        raise KnowledgeValidationError(
                            f"Forbidden raw telemetry or credential key returned in Qdrant payload: {bad_key}"
                        )
                    doc_id_raw = payload.get("document_id")
                    if not isinstance(doc_id_raw, str) or not doc_id_raw.strip():
                        raise KnowledgeValidationError(
                            "Malformed Qdrant chunk payload: missing document_id"
                        )
                    doc_id = doc_id_raw.strip()
                    payload_tenant = _extract_valid_payload_tenant(payload)
                    if (
                        doc_id in all_seen_doc_tenants
                        and all_seen_doc_tenants[doc_id] != payload_tenant
                    ):
                        raise KnowledgeValidationError(
                            f"Conflicting tenant_id across chunks for document '{doc_id}'"
                        )
                    all_seen_doc_tenants[doc_id] = payload_tenant

                    if filters.tenant_id is not None and payload_tenant != filters.tenant_id:
                        continue
                    if allowed_domain_values and payload.get("domain") not in allowed_domain_values:
                        continue
                    if filters.source_id and str(payload.get("source_id") or "").strip().lower() != filters.source_id:
                        continue
                    if filters.document_id and doc_id != filters.document_id:
                        continue
                    if filters.mitre_technique and filters.mitre_technique not in [
                        str(t).strip().upper()
                        for t in (payload.get("mitre_techniques") or [])
                        if isinstance(t, str)
                    ]:
                        continue
                    if filters.mitre_tactic and filters.mitre_tactic not in [
                        str(t).strip().upper()
                        for t in (payload.get("mitre_tactics") or [])
                        if isinstance(t, str)
                    ]:
                        continue
                    if filters.ioc_type and str(payload.get("ioc_type") or "").strip().lower() != filters.ioc_type:
                        continue
                    if filters.verdict and str(payload.get("verdict") or "").strip().lower() != filters.verdict:
                        continue
                    if filters.exclude_expired and payload.get("is_expired") is not False:
                        continue
                    if filters.exclude_revoked and payload.get("revoked") is not False:
                        continue
                    if filters.exclude_untrusted and payload.get("is_untrusted_data") is not False:
                        continue
                    if norm_ioc is not None:
                        payload_iocs = [
                            str(item).strip().lower()
                            for item in (payload.get("ioc_refs") or [])
                            if isinstance(item, str)
                        ]
                        if norm_ioc not in payload_iocs:
                            continue

                    if doc_id not in docs_tags and len(docs_tags) >= bounded_max_docs:
                        truncated = True
                        incomplete = True
                        diagnostic_code = "qdrant_scroll_truncated_max_documents"
                        truncation_reason = (
                            f"Qdrant metadata scroll truncated cleanly at max_documents="
                            f"{bounded_max_docs}; additional matching documents remain"
                        )
                        logger.warning(truncation_reason)
                        break

                    doc_tenants[doc_id] = payload_tenant
                    bucket = docs_tags.setdefault(
                        doc_id,
                        {
                            "mitre_tactics": [],
                            "mitre_techniques": [],
                            "ioc_refs": [],
                            "tags": [],
                        },
                    )
                    for key, cap in (
                        ("mitre_tactics", 16),
                        ("mitre_techniques", 32),
                        ("ioc_refs", 64),
                        ("tags", 32),
                    ):
                        raw_list = payload.get(key) or []
                        if isinstance(raw_list, (list, tuple)):
                            target = bucket[key]
                            for entry in raw_list:
                                if not isinstance(entry, str):
                                    continue
                                val = entry.strip()
                                if not val or has_unsafe_control_chars(val):
                                    continue
                                if val not in target and len(target) < cap:
                                    target.append(val)

                if truncated:
                    break
                if validated_next is None:
                    break
                if scanned >= bounded_max:
                    truncated = True
                    incomplete = True
                    diagnostic_code = "qdrant_scroll_truncated_max_points"
                    truncation_reason = (
                        f"Qdrant metadata scroll truncated cleanly at max_points={bounded_max} "
                        "with remaining cursor"
                    )
                    logger.warning(truncation_reason)
                    break
                if pages_fetched >= max_pages:
                    truncated = True
                    incomplete = True
                    diagnostic_code = "qdrant_scroll_truncated_max_pages"
                    truncation_reason = (
                        f"Qdrant metadata scroll truncated cleanly at max_pages={max_pages} "
                        "with remaining cursor"
                    )
                    logger.warning(truncation_reason)
                    break
                offset_cursor = validated_next

            diagnostics = QdrantMetadataScrollDiagnostics(
                scanned_points=scanned,
                pages_fetched=pages_fetched,
                unique_documents=len(docs_tags),
                truncated=truncated,
                truncation_reason=truncation_reason,
                diagnostic_code=diagnostic_code,
                next_offset_present=last_next_offset is not None,
                incomplete=incomplete,
            )
            self.last_scroll_diagnostics = diagnostics
            return QdrantMetadataScrollResult(
                docs_tags=docs_tags,
                doc_tenants=doc_tenants,
                diagnostics=diagnostics,
            )
        except (KnowledgeValidationError, KnowledgeStorageUnavailableError, KnowledgeStorageTimeoutError):
            raise
        except Exception as exc:
            _raise_qdrant_operation_error("metadata lookup", timeout, exc)

    async def query_document_metadata_by_filters(
        self,
        config: QdrantCollectionConfig,
        *,
        filters: RAGMetadataFilter,
        max_points: int = 2000,
        timeout_seconds: Optional[float] = None,
    ) -> Dict[str, Dict[str, List[str]]]:
        """
        Backward-compatible wrapper over `scroll_document_metadata_by_filters`,
        recording explicit pagination diagnostics in `self.last_scroll_diagnostics`.
        """
        res = await self.scroll_document_metadata_by_filters(
            config,
            filters=filters,
            max_points=max_points,
            timeout_seconds=timeout_seconds,
        )
        return res.docs_tags
