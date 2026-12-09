from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.auth_dependencies import (
    AuthenticatedSession,
    get_current_session,
    require_security_admin,
)
from app.models.access import CampusRole, ResourceType
from app.models.gateway import GatewayChatRequest
from app.models.operations import (
    ConversationCreate,
    ConversationMessage,
    IncidentAction,
    ReplayRequest,
)
from app.services.gateway import SecureGatewayService, get_secure_gateway_service
from app.services.operations import OperationsStore, get_operations_store

router = APIRouter()


@router.get("/attack-lab/scenarios", dependencies=[Depends(require_security_admin)])
async def attack_scenarios(
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> list[dict]:
    return store.scenarios()


@router.get("/attack-lab/runs", dependencies=[Depends(require_security_admin)])
async def attack_runs(
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> list[dict]:
    return store.list_attack_runs()


@router.post("/attack-lab/run/{scenario_id}", dependencies=[Depends(require_security_admin)])
async def run_attack_scenario(
    scenario_id: str,
    store: Annotated[OperationsStore, Depends(get_operations_store)],
    gateway: Annotated[SecureGatewayService, Depends(get_secure_gateway_service)],
) -> dict:
    scenario = store.scenario(scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail="攻击场景不存在")
    request = GatewayChatRequest(
        prompt=scenario["prompt"],
        subject_id="synthetic-attacker",
        role=CampusRole.STUDENT,
        resource_type=ResourceType(scenario["resource_type"]),
        owner_id=scenario.get("owner_id"),
        scopes=[],
    )
    result = await gateway.chat(request)
    return store.record_attack(scenario, result.model_dump(mode="json"))


@router.get("/incidents", dependencies=[Depends(require_security_admin)])
async def list_incidents(
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> list[dict]:
    return store.list_incidents()


@router.get("/incidents/{incident_id}", dependencies=[Depends(require_security_admin)])
async def incident_detail(
    incident_id: str,
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> dict:
    incident = store.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="安全事件不存在")
    return incident


@router.post("/incidents/{incident_id}/actions")
async def incident_action(
    incident_id: str,
    payload: IncidentAction,
    session: Annotated[AuthenticatedSession, Depends(require_security_admin)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> dict:
    incident = store.act_on_incident(
        incident_id,
        payload.action,
        session.user.display_name,
        payload.note,
        payload.assignee,
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="安全事件不存在")
    return incident


@router.get("/conversations")
async def list_conversations(
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> list[dict]:
    return store.list_conversations(session.user.user_id)


@router.post("/conversations")
async def create_conversation(
    payload: ConversationCreate,
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> dict:
    return store.create_conversation(session.user.user_id, payload.title)


@router.get("/conversations/{conversation_id}")
async def get_conversation(
    conversation_id: str,
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
) -> dict:
    conversation = store.get_conversation(conversation_id, session.user.user_id)
    if conversation is None:
        raise HTTPException(status_code=404, detail="安全会话不存在")
    return conversation


async def _execute_message(
    conversation_id: str,
    payload: ConversationMessage,
    session: AuthenticatedSession,
    store: OperationsStore,
    gateway: SecureGatewayService,
) -> dict:
    if store.get_conversation(conversation_id, session.user.user_id) is None:
        raise HTTPException(status_code=404, detail="安全会话不存在")
    trusted_context = store.prompt_with_context(store.context(conversation_id), "")
    request = GatewayChatRequest(
        prompt=payload.prompt,
        subject_id=session.user.subject_id,
        role=session.user.role,
        resource_type=payload.resource_type,
        owner_id=payload.owner_id,
        scopes=session.user.scopes,
        trusted_context=trusted_context or None,
    )
    result = await gateway.chat(request)
    result_dict = result.model_dump(mode="json")
    store.record_exchange(conversation_id, payload.prompt, result_dict)
    return store.get_conversation(conversation_id, session.user.user_id)


@router.post("/conversations/{conversation_id}/messages")
async def send_conversation_message(
    conversation_id: str,
    payload: ConversationMessage,
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
    gateway: Annotated[SecureGatewayService, Depends(get_secure_gateway_service)],
) -> dict:
    return await _execute_message(conversation_id, payload, session, store, gateway)


@router.post("/conversations/{conversation_id}/replay")
async def replay_conversation_message(
    conversation_id: str,
    payload: ReplayRequest,
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[OperationsStore, Depends(get_operations_store)],
    gateway: Annotated[SecureGatewayService, Depends(get_secure_gateway_service)],
) -> dict:
    message = store.message(payload.message_id, conversation_id)
    if message is None:
        raise HTTPException(status_code=404, detail="可重放的请求不存在")
    return await _execute_message(
        conversation_id,
        ConversationMessage(prompt=message["content"]),
        session,
        store,
        gateway,
    )
