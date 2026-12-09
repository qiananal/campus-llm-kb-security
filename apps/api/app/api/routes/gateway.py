from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.auth_dependencies import AuthenticatedSession, get_current_session
from app.models.gateway import GatewayChatRequest, GatewayChatResponse
from app.services.abuse import (
    AbuseProtectionStore,
    RateLimitExceeded,
    get_abuse_protection_store,
)
from app.services.gateway import SecureGatewayService, get_secure_gateway_service
from app.services.policy import PolicyStore, get_policy_store

router = APIRouter()


@router.post("/chat", response_model=GatewayChatResponse)
async def secure_chat(
    payload: GatewayChatRequest,
    service: Annotated[SecureGatewayService, Depends(get_secure_gateway_service)],
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    abuse: Annotated[AbuseProtectionStore, Depends(get_abuse_protection_store)],
    policy_store: Annotated[PolicyStore, Depends(get_policy_store)],
) -> GatewayChatResponse:
    identifier = f"user:{session.user.user_id}"
    policy = policy_store.get()
    try:
        abuse.check_rate(
            identifier,
            "gateway",
            policy.gateway_rate_limit_per_minute,
            60,
        )
    except RateLimitExceeded as error:
        raise HTTPException(
            status_code=429,
            detail=str(error),
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    trusted_payload = payload.model_copy(
        update={
            "subject_id": session.user.subject_id,
            "role": session.user.role,
            "scopes": session.user.scopes,
            "trusted_context": None,
        }
    )
    response = await service.chat(trusted_payload)
    if response.stopped_at in {"access_control", "input_guard"}:
        abuse.record_violation(
            identifier,
            threshold=policy.attack_auto_block_threshold,
            block_minutes=policy.attack_block_minutes,
            reason=f"重复触发安全网关阻断：{response.stopped_at}",
        )
    return response
