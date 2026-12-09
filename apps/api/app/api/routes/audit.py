from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.auth_dependencies import require_security_admin
from app.services.audit import AuditStore, get_audit_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.get("/records")
def list_audit_records(
    store: Annotated[AuditStore, Depends(get_audit_store)],
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    return store.list_records(limit)


@router.get("/summary")
def audit_summary(store: Annotated[AuditStore, Depends(get_audit_store)]) -> dict:
    return store.summary()
