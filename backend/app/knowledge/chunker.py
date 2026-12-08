"""
AutoSOC — Phase 3 Week 8 Day 51 Deterministic Security Knowledge Chunker.

Splits validated UTF-8 security documents into bounded overlapping chunks with
exact character offsets, deterministic UUID v5 chunk IDs, and full provenance
preservation without mutating or executing document text.
"""

from __future__ import annotations

import hashlib
from typing import List, Tuple

from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    KnowledgeChunk,
    KnowledgeChunkMetadata,
    KnowledgeDocumentInput,
    KnowledgeValidationError,
    compute_deterministic_chunk_id,
    normalize_knowledge_text,
)


def _compute_spans(
    text: str,
    *,
    chunk_size: int,
    chunk_overlap: int,
    max_chunks: int,
) -> List[Tuple[int, int]]:
    """Compute bounded overlapping `(start, end)` character spans over normalized text."""
    total_len = len(text)
    if total_len == 0:
        raise KnowledgeValidationError("Cannot chunk empty document content")
    if chunk_size < 100 or chunk_size > 4000:
        raise KnowledgeValidationError("chunk_size must be between 100 and 4000 characters")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise KnowledgeValidationError("chunk_overlap must be >= 0 and < chunk_size")
    if max_chunks < 1 or max_chunks > 512:
        raise KnowledgeValidationError("max_chunks must be between 1 and 512")

    spans: List[Tuple[int, int]] = []
    pos = 0
    while pos < total_len:
        if len(spans) >= max_chunks:
            raise KnowledgeValidationError(
                f"Document chunk count exceeds max_chunks={max_chunks}"
            )
        raw_end = min(total_len, pos + chunk_size)
        end = raw_end
        if raw_end < total_len:
            # Prefer clean break near paragraph or whitespace in the second half of window
            min_break = pos + max(chunk_size // 2, 1)
            para_break = text.rfind("\n\n", min_break, raw_end)
            if para_break != -1 and para_break > min_break:
                end = para_break
            else:
                line_break = text.rfind("\n", min_break, raw_end)
                if line_break != -1 and line_break > min_break:
                    end = line_break
                else:
                    ws_break = text.rfind(" ", min_break, raw_end)
                    if ws_break != -1 and ws_break > min_break:
                        end = ws_break

        # Advance span edges cleanly past leading/trailing whitespace without leaving empty slice
        span_start = pos
        while span_start < end and text[span_start].isspace():
            span_start += 1
        span_end = end
        while span_end > span_start and text[span_end - 1].isspace():
            span_end -= 1

        if span_end > span_start:
            spans.append((span_start, span_end))

        if end >= total_len:
            break
        next_pos = max(pos + 1, end - chunk_overlap)
        while next_pos < total_len and text[next_pos].isspace() and next_pos < end:
            next_pos += 1
        pos = next_pos

    if not spans:
        raise KnowledgeValidationError("Document produced zero non-whitespace chunks")
    return spans


def chunk_knowledge_document(
    document: KnowledgeDocumentInput,
    *,
    chunk_size: int = 800,
    chunk_overlap: int = 100,
    max_chunks: int = 64,
    collection_version: str = DEFAULT_COLLECTION_VERSION,
) -> List[KnowledgeChunk]:
    """
    Chunk a validated `KnowledgeDocumentInput` deterministically into `KnowledgeChunk`s
    with exact offsets, deterministic UUID v5 IDs, and complete source provenance.
    """
    if not isinstance(document, KnowledgeDocumentInput):
        raise KnowledgeValidationError("document must be a KnowledgeDocumentInput instance")

    normalized_text = normalize_knowledge_text(document.content)
    content_sha = document.content_sha256()
    doc_id = document.document_id()
    spans = _compute_spans(
        normalized_text,
        chunk_size=chunk_size,
        chunk_overlap=chunk_overlap,
        max_chunks=max_chunks,
    )
    total_chunks = len(spans)
    meta_in = document.metadata

    chunks: List[KnowledgeChunk] = []
    for idx, (c_start, c_end) in enumerate(spans):
        slice_text = normalized_text[c_start:c_end]
        chunk_sha = hashlib.sha256(slice_text.encode("utf-8")).hexdigest()
        chunk_id = compute_deterministic_chunk_id(
            document_id=doc_id,
            chunk_index=idx,
            chunk_sha256=chunk_sha,
        )
        chunk_meta = KnowledgeChunkMetadata(
            document_id=doc_id,
            chunk_index=idx,
            total_chunks=total_chunks,
            char_start=c_start,
            char_end=c_end,
            chunk_sha256=chunk_sha,
            content_sha256=content_sha,
            source_id=meta_in.source_id,
            external_id=meta_in.external_id,
            title=meta_in.title,
            domain=meta_in.domain,
            source_uri=meta_in.source_uri,
            tenant_id=meta_in.tenant_id,
            mitre_tactics=list(meta_in.mitre_tactics),
            mitre_techniques=list(meta_in.mitre_techniques),
            ioc_refs=list(meta_in.ioc_refs),
            tags=list(meta_in.tags),
            collected_at=meta_in.collected_at,
            source_version=meta_in.source_version,
            is_expired=meta_in.is_expired,
            revoked=meta_in.revoked,
            is_untrusted_data=meta_in.is_untrusted_data,
            ioc_type=meta_in.ioc_type,
            verdict=meta_in.verdict,
            collection_version=collection_version,
            configured_chunk_size_chars=chunk_size,
            configured_chunk_overlap_chars=chunk_overlap,
        )
        chunks.append(KnowledgeChunk(chunk_id=chunk_id, text=slice_text, metadata=chunk_meta))
    return chunks
