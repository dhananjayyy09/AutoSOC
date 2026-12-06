"""
AutoSOC — Phase 3 Week 8 Day 51 Qdrant Knowledge Vector Store.

Manages collection initialization, explicit dimension/distance parity checks,
bounded batch upserts, duplicate-document lookup, and filtered similarity search
against Qdrant (`qdrant-client==1.6.2`) using bounded timeouts and clean error
classification without breaking `QdrantService` diagnostics.
"""

from __future__ import annotations

import asyncio
from typing import Any, List, Optional, Sequence, Tuple

import httpx
from qdrant_client.http import models as qm
from qdrant_client.http.exceptions import ResponseHandlingException

from app.core.config import settings
from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    DEFAULT_TENANT_ID,
    EmbeddingDistanceEnum,
    KnowledgeChunk,
    KnowledgeCollectionMismatchError,
    KnowledgeCollectionStatus,
    KnowledgeDomainEnum,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGRetrievedChunk,
)
from app.knowledge.embeddings import validate_embedding_vectors
from app.services.qdrant_client import QdrantService, qdrant_service
from app.threat_intelligence.schemas import contains_forbidden_ti_keys

_DISTANCE_MAP = {
    EmbeddingDistanceEnum.COSINE: qm.Distance.COSINE,
    EmbeddingDistanceEnum.DOT: qm.Distance.DOT,
    EmbeddingDistanceEnum.EUCLID: qm.Distance.EUCLID,
}


def _extract_vector_params(collection_info: Any) -> Tuple[Optional[int], Optional[str], Optional[int]]:
    """Inspect Qdrant CollectionInfo vector size, distance, and points count across SDK/HTTP."""
    if isinstance(collection_info, dict):
        res = collection_info.get("result") or {}
        cfg = res.get("config") or {}
        params = cfg.get("params") or {}
        vectors = params.get("vectors") or {}
        size = vectors.get("size") if isinstance(vectors, dict) else None
        dist = vectors.get("distance") if isinstance(vectors, dict) else None
        points_cnt = res.get("points_count")
        return (
            int(size) if size is not None else None,
            str(dist) if dist is not None else None,
            int(points_cnt) if points_cnt is not None else None,
        )
    cfg = getattr(collection_info, "config", None)
    params = getattr(cfg, "params", None) if cfg is not None else None
    vectors = getattr(params, "vectors", None) if params is not None else None
    if vectors is None:
        return None, None, None
    size = getattr(vectors, "size", None)
    dist = getattr(vectors, "distance", None)
    if size is None and isinstance(vectors, dict):
        size = vectors.get("size")
        dist = vectors.get("distance")
    dist_val = getattr(dist, "value", dist)
    points_raw = getattr(collection_info, "points_count", None)
    return (
        int(size) if size is not None else None,
        str(dist_val) if dist_val is not None else None,
        int(points_raw) if points_raw is not None else None,
    )


def _build_qdrant_filter(filters: Optional[RAGMetadataFilter]) -> Optional[qm.Filter]:
    effective = filters if filters is not None else RAGMetadataFilter()
    must: List[qm.FieldCondition] = []
    if effective.domain is not None:
        must.append(
            qm.FieldCondition(key="domain", match=qm.MatchValue(value=effective.domain.value))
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
    return qm.Filter(must=must) if must else None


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
        except ResponseHandlingException:
            rest_uri = getattr(getattr(client, "_client", None), "rest_uri", None)
            base_url = (
                str(rest_uri).rstrip("/")
                if rest_uri
                else f"http://{settings.QDRANT_HOST}:{settings.QDRANT_PORT}"
            )
            async with httpx.AsyncClient(timeout=timeout) as http_client:
                resp = await http_client.get(f"{base_url}/collections/{collection_name}")
                resp.raise_for_status()
                return _extract_vector_params(resp.json())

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
        except (KnowledgeCollectionMismatchError, KnowledgeStorageUnavailableError):
            raise
        except asyncio.TimeoutError as exc:
            raise KnowledgeStorageTimeoutError(
                f"Qdrant collection operation timed out after {timeout:.1f}s"
            ) from exc
        except Exception as exc:
            raise KnowledgeStorageUnavailableError(
                f"Qdrant collection error ({type(exc).__name__})"
            ) from exc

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
        except asyncio.TimeoutError as exc:
            raise KnowledgeStorageTimeoutError(
                f"Qdrant duplicate check timed out after {timeout:.1f}s"
            ) from exc
        except Exception as exc:
            raise KnowledgeStorageUnavailableError(
                f"Qdrant duplicate check failed ({type(exc).__name__})"
            ) from exc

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

        points = [
            qm.PointStruct(
                id=chunk.chunk_id,
                vector=vec,
                payload=chunk.to_qdrant_payload(),
            )
            for chunk, vec in zip(chunks, validated_vecs)
        ]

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
        except asyncio.TimeoutError as exc:
            raise KnowledgeStorageTimeoutError(
                f"Qdrant upsert timed out after {timeout:.1f}s"
            ) from exc
        except Exception as exc:
            raise KnowledgeStorageUnavailableError(
                f"Qdrant upsert failed ({type(exc).__name__})"
            ) from exc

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
        bounded_k = max(1, min(50, int(top_k)))
        client = self._require_client()
        timeout = self._effective_timeout(timeout_seconds)
        qdrant_filter = _build_qdrant_filter(filters)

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
        except asyncio.TimeoutError as exc:
            raise KnowledgeStorageTimeoutError(
                f"Qdrant search timed out after {timeout:.1f}s"
            ) from exc
        except Exception as exc:
            raise KnowledgeStorageUnavailableError(
                f"Qdrant search failed ({type(exc).__name__})"
            ) from exc

        results: List[RAGRetrievedChunk] = []
        for point in hits or []:
            payload = getattr(point, "payload", None)
            if not isinstance(payload, dict):
                continue
            if contains_forbidden_ti_keys(payload):
                raise KnowledgeValidationError(
                    "Forbidden raw telemetry or credential key returned in Qdrant payload"
                )
            try:
                domain_val = KnowledgeDomainEnum(str(payload.get("domain", "")))
                chunk = RAGRetrievedChunk(
                    chunk_id=str(payload.get("chunk_id") or getattr(point, "id", "")),
                    document_id=str(payload["document_id"]),
                    score=float(getattr(point, "score", 0.0)),
                    text=str(payload["text"]),
                    source_id=str(payload["source_id"]),
                    external_id=payload.get("external_id"),
                    title=str(payload["title"]),
                    domain=domain_val,
                    source_uri=payload.get("source_uri"),
                    tenant_id=str(payload.get("tenant_id") or DEFAULT_TENANT_ID),
                    chunk_index=int(payload["chunk_index"]),
                    total_chunks=int(payload["total_chunks"]),
                    mitre_tactics=list(payload.get("mitre_tactics") or []),
                    mitre_techniques=list(payload.get("mitre_techniques") or []),
                    ioc_refs=list(payload.get("ioc_refs") or []),
                    tags=list(payload.get("tags") or []),
                    collected_at=str(payload["collected_at"]),
                    source_version=payload.get("source_version"),
                    is_expired=bool(payload.get("is_expired", False)),
                    revoked=bool(payload.get("revoked", False)),
                    is_untrusted_data=bool(payload.get("is_untrusted_data", True)),
                    ioc_type=payload.get("ioc_type"),
                    verdict=payload.get("verdict"),
                    collection_version=str(
                        payload.get("collection_version") or DEFAULT_COLLECTION_VERSION
                    ),
                )
                results.append(chunk)
            except Exception as exc:
                raise KnowledgeValidationError(
                    f"Malformed Qdrant chunk payload returned ({type(exc).__name__})"
                ) from exc
        return results
