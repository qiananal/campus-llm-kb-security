from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.auth_dependencies import require_security_admin
from app.models.policy import SecurityPolicy
from app.services.policy import PolicyStore, get_policy_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.get("", response_model=SecurityPolicy)
def get_policy(store: Annotated[PolicyStore, Depends(get_policy_store)]) -> SecurityPolicy:
    return store.get()


@router.put("", response_model=SecurityPolicy)
def update_policy(
    policy: SecurityPolicy,
    store: Annotated[PolicyStore, Depends(get_policy_store)],
) -> SecurityPolicy:
    return store.save(policy)


@router.get("/history")
def policy_history(
    store: Annotated[PolicyStore, Depends(get_policy_store)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[dict]:
    return store.history(limit)


@router.post("/rollback/{version}", response_model=SecurityPolicy)
def rollback_policy(
    version: int,
    store: Annotated[PolicyStore, Depends(get_policy_store)],
) -> SecurityPolicy:
    policy = store.rollback(version)
    if policy is None:
        raise HTTPException(status_code=404, detail="策略版本不存在")
    return policy
