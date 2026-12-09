from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.auth_dependencies import require_security_admin
from app.services.analytics import SecurityAnalyticsService, get_security_analytics_service

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.get("/analytics")
async def security_analytics(
    service: Annotated[SecurityAnalyticsService, Depends(get_security_analytics_service)],
) -> dict:
    return service.snapshot()


@router.get("/export.csv")
async def export_csv(
    service: Annotated[SecurityAnalyticsService, Depends(get_security_analytics_service)],
) -> Response:
    filename = f"security-report-{datetime.now(UTC).date().isoformat()}.csv"
    return Response(
        content=service.export_csv(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/export.html")
async def export_html(
    service: Annotated[SecurityAnalyticsService, Depends(get_security_analytics_service)],
) -> Response:
    filename = f"security-report-{datetime.now(UTC).date().isoformat()}.html"
    return Response(
        content=service.export_html(),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
