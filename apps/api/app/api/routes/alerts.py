from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.auth_dependencies import require_security_admin
from app.models.alert import AlertStatus, AlertUpdate
from app.services.alerts import AlertStore, get_alert_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.get("")
async def list_alerts(
    store: Annotated[AlertStore, Depends(get_alert_store)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    status: AlertStatus | None = None,
) -> list[dict]:
    return store.list_alerts(limit, status.value if status else None)


@router.get("/summary")
async def alert_summary(
    store: Annotated[AlertStore, Depends(get_alert_store)],
) -> dict:
    return store.summary()


@router.patch("/{alert_id}")
async def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    store: Annotated[AlertStore, Depends(get_alert_store)],
) -> dict:
    alert = store.update(alert_id, payload)
    if alert is None:
        raise HTTPException(status_code=404, detail="告警不存在")
    return alert
