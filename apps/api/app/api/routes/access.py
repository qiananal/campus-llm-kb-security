from typing import Annotated

from fastapi import APIRouter, Depends

from app.api.auth_dependencies import require_security_admin
from app.models.access import AccessRequest, AccessResponse
from app.services.access_control import AccessControlService, get_access_control_service
from app.services.alerts import AlertStore, get_alert_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.post("/evaluate", response_model=AccessResponse)
async def evaluate_access(
    payload: AccessRequest,
    service: Annotated[AccessControlService, Depends(get_access_control_service)],
    alert_store: Annotated[AlertStore, Depends(get_alert_store)],
) -> AccessResponse:
    response = service.evaluate(payload)
    alert_store.capture_access(payload, response)
    return response
