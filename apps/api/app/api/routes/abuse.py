from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.auth_dependencies import require_security_admin
from app.services.abuse import AbuseProtectionStore, get_abuse_protection_store

router = APIRouter(dependencies=[Depends(require_security_admin)])


@router.get("/blocks")
async def list_blocks(
    store: Annotated[AbuseProtectionStore, Depends(get_abuse_protection_store)],
) -> list[dict]:
    return store.list_blocks()


@router.delete("/blocks/{identifier}", status_code=204)
async def unblock(
    identifier: str,
    store: Annotated[AbuseProtectionStore, Depends(get_abuse_protection_store)],
) -> None:
    if not store.unblock(identifier):
        raise HTTPException(status_code=404, detail="封禁记录不存在")
