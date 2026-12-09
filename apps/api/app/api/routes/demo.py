from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.api.auth_dependencies import require_security_admin
from app.services.alerts import AlertStore, get_alert_store
from app.services.audit import AuditStore, get_audit_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


class DemoResetRequest(BaseModel):
    confirmation: Literal["RESET_SYNTHETIC_DEMO_DATA"]


@router.post("/reset")
async def reset_synthetic_demo_data(
    _: DemoResetRequest,
    audit: Annotated[AuditStore, Depends(get_audit_store)],
    alerts: Annotated[AlertStore, Depends(get_alert_store)],
) -> dict:
    return {
        "deleted_audits": audit.delete_synthetic_demo(),
        "deleted_alerts": alerts.delete_synthetic_demo(),
    }
