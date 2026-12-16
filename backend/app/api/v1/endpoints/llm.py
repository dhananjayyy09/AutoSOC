"""
AutoSOC API v1 - LLM Provider Status Endpoint (Day 12 / Phase 4 Days 78-81)

Exposes a sanitized operational readiness snapshot for the configured local
LLM provider (`GET /api/v1/llm/status`) via FastAPI dependency injection without
sending prompts or leaking secrets.
"""

from fastapi import APIRouter, Depends, status

from app.core.config import settings
from app.llm import LLMProviderStatusResponse, LLMRuntimeService

router = APIRouter()
_default_llm_service = LLMRuntimeService()


def get_llm_service() -> LLMRuntimeService:
    """
    FastAPI dependency provider resolving the active LLMRuntimeService.
    Uses `_default_llm_service` cleanly when settings point at the runtime singleton
    or when tests override either `Depends(get_llm_service)` or `_default_llm_service`.
    """
    return _default_llm_service


@router.get(
    "/status",
    status_code=status.HTTP_200_OK,
    response_model=LLMProviderStatusResponse,
    summary="Get Configured LLM Provider Operational Status",
)
async def get_llm_provider_status(
    service: LLMRuntimeService = Depends(get_llm_service),
) -> LLMProviderStatusResponse:
    """
    Return sanitized readiness and configuration state (disabled, unconfigured,
    ready, unavailable, or error) for the configured LLM provider.
    """
    if service is _default_llm_service and getattr(_default_llm_service, "_settings", None) is settings:
        return await _default_llm_service.get_status()
    return await service.get_status()
