from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from app.services.alerts import AlertStore, get_alert_store
from app.services.file_security import FileSecurityService, get_file_security_service
from app.services.policy import PolicyStore, get_policy_store

router = APIRouter()
MAX_FILE_SIZE = 10 * 1024 * 1024


@router.post("/scan")
async def scan_file(
    service: Annotated[FileSecurityService, Depends(get_file_security_service)],
    alert_store: Annotated[AlertStore, Depends(get_alert_store)],
    policy_store: Annotated[PolicyStore, Depends(get_policy_store)],
    file: Annotated[UploadFile, File()],
) -> dict:
    content = await file.read(MAX_FILE_SIZE + 1)
    await file.close()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="文件不得超过 10 MB")
    if not content:
        raise HTTPException(status_code=400, detail="文件内容为空")
    result = await service.scan(file.filename or "unnamed", content, policy_store.get())
    alert_store.capture_file(result)
    return result
