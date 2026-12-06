from fastapi import APIRouter
from app.api.v1.endpoints import alerts, detections, events, incidents, llm, stats, system

api_v1_router = APIRouter()
api_v1_router.include_router(system.router, prefix="/system", tags=["System"])
api_v1_router.include_router(events.router, prefix="/events", tags=["Events"])
api_v1_router.include_router(detections.router, prefix="/detections", tags=["Detections"])
api_v1_router.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
api_v1_router.include_router(incidents.router, prefix="/incidents", tags=["Incidents"])
api_v1_router.include_router(stats.router, prefix="/stats", tags=["Stats"])
api_v1_router.include_router(llm.router, prefix="/llm", tags=["LLM"])
