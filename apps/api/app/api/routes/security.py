from typing import Annotated

from fastapi import APIRouter, Depends

from app.models.security import ScanRequest, ScanResponse
from app.services.alerts import AlertStore, get_alert_store
from app.services.audit import AuditStore, get_audit_store
from app.services.policy import PolicyStore, get_policy_store
from app.services.security.orchestrator import SecurityOrchestrator, get_security_orchestrator
from app.services.security.output_orchestrator import (
    OutputSecurityOrchestrator,
    get_output_security_orchestrator,
)

router = APIRouter()


@router.post("/scan", response_model=ScanResponse)
async def scan_text(
    payload: ScanRequest,
    orchestrator: Annotated[SecurityOrchestrator, Depends(get_security_orchestrator)],
    audit_store: Annotated[AuditStore, Depends(get_audit_store)],
    policy_store: Annotated[PolicyStore, Depends(get_policy_store)],
    alert_store: Annotated[AlertStore, Depends(get_alert_store)],
) -> ScanResponse:
    response = await orchestrator.scan(payload, policy_store.get())
    audit_store.record(payload, response)
    source = "demo_input_guard" if payload.context.get("synthetic_demo") else "input_guard"
    alert_store.capture_security(response, source)
    return response


@router.post("/scan-output", response_model=ScanResponse)
async def scan_model_output(
    payload: ScanRequest,
    orchestrator: Annotated[
        OutputSecurityOrchestrator, Depends(get_output_security_orchestrator)
    ],
    audit_store: Annotated[AuditStore, Depends(get_audit_store)],
    alert_store: Annotated[AlertStore, Depends(get_alert_store)],
    policy_store: Annotated[PolicyStore, Depends(get_policy_store)],
) -> ScanResponse:
    payload.user_role = "model_output"
    response = await orchestrator.scan(payload, policy_store.get())
    audit_store.record(payload, response)
    alert_store.capture_security(response, "output_guard")
    return response
