"""
AutoSOC - Phase 4 RAG Integration Boundary Package

Re-exports the provider-neutral RAG-to-LLM context boundary built cleanly over
Phase 3 `app.knowledge.retrieval.RAGRetrievalService` without duplicating Qdrant
storage, embedding adapters, or calibrated retrieval thresholds.
"""

from app.llm.rag_boundary import (
    RAG_CONTEXT_BEGIN_DELIMITER,
    RAG_CONTEXT_END_DELIMITER,
    LLMRagContextBoundary,
    LLMRagContextBundle,
    LLMRagContextChunk,
    LLMRagContextRequest,
    build_rag_evidence_ref_id,
)

__all__ = [
    "LLMRagContextBoundary",
    "LLMRagContextBundle",
    "LLMRagContextChunk",
    "LLMRagContextRequest",
    "RAG_CONTEXT_BEGIN_DELIMITER",
    "RAG_CONTEXT_END_DELIMITER",
    "build_rag_evidence_ref_id",
]
