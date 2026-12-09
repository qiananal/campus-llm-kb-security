from typing import Annotated

from fastapi import APIRouter, Depends

from app.services.system_health import SystemHealthService, get_system_health_service

router = APIRouter()


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "campus-ai-security-api"}


@router.get("/health/dependencies")
async def dependency_health(
    service: Annotated[SystemHealthService, Depends(get_system_health_service)],
) -> dict:
    return await service.inspect()
