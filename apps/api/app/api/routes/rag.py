from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from app.api.auth_dependencies import (
    AuthenticatedSession,
    get_current_session,
    require_security_admin,
)
from app.models.rag import DemoImportRequest, KnowledgeBaseCreate, RagQueryRequest
from app.services.rag import RagError, RagService, get_rag_service

router = APIRouter()


@router.get("/knowledge-bases")
async def list_knowledge_bases(
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    service: Annotated[RagService, Depends(get_rag_service)],
) -> list[dict]:
    return service.list_knowledge_bases(session.user.user_id, session.user.role.value)


@router.post("/knowledge-bases")
async def create_knowledge_base(
    payload: KnowledgeBaseCreate,
    session: Annotated[AuthenticatedSession, Depends(require_security_admin)],
    service: Annotated[RagService, Depends(get_rag_service)],
) -> dict:
    return service.create_knowledge_base(payload, session.user.user_id)


@router.get("/documents", dependencies=[Depends(require_security_admin)])
async def list_documents(
    service: Annotated[RagService, Depends(get_rag_service)],
    knowledge_base_id: str | None = None,
) -> list[dict]:
    return service.list_documents(knowledge_base_id)


@router.post("/knowledge-bases/{knowledge_base_id}/documents")
async def upload_document(
    knowledge_base_id: str,
    session: Annotated[AuthenticatedSession, Depends(require_security_admin)],
    service: Annotated[RagService, Depends(get_rag_service)],
    file: Annotated[UploadFile, File()],
) -> dict:
    content = await file.read()
    try:
        return await service.ingest(
            knowledge_base_id,
            file.filename or "document",
            content,
            session.user.user_id,
        )
    except RagError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@router.delete("/documents/{document_id}", status_code=204)
async def delete_document(
    document_id: str,
    service: Annotated[RagService, Depends(get_rag_service)],
    _: Annotated[AuthenticatedSession, Depends(require_security_admin)],
) -> None:
    if not service.delete_document(document_id):
        raise HTTPException(status_code=404, detail="文档不存在")


@router.post("/import-demo")
async def import_demo_documents(
    payload: DemoImportRequest,
    session: Annotated[AuthenticatedSession, Depends(require_security_admin)],
    service: Annotated[RagService, Depends(get_rag_service)],
) -> dict:
    project_root = Path.cwd().resolve()
    directory = (project_root / payload.directory).resolve()
    if project_root not in directory.parents and directory != project_root:
        raise HTTPException(status_code=400, detail="导入目录必须位于项目目录内")
    if not directory.is_dir():
        raise HTTPException(status_code=404, detail="演示文档目录不存在")
    allowed = {".pdf", ".docx", ".txt", ".md"}
    files = [
        path for path in directory.iterdir() if path.is_file() and path.suffix.lower() in allowed
    ]
    if payload.filenames:
        selected = set(payload.filenames)
        files = [path for path in files if path.name in selected]
    results = []
    for path in sorted(files):
        try:
            item = await service.ingest(
                payload.knowledge_base_id,
                path.name,
                path.read_bytes(),
                session.user.user_id,
                payload.max_pages,
            )
            results.append({"filename": path.name, "status": item["status"], "document": item})
        except RagError as error:
            results.append({"filename": path.name, "status": "failed", "error": str(error)})
    return {
        "total": len(results),
        "ready": sum(item["status"] == "ready" for item in results),
        "blocked": sum(item["status"] == "blocked" for item in results),
        "failed": sum(item["status"] == "failed" for item in results),
        "results": results,
    }


@router.post("/query")
async def rag_query(
    payload: RagQueryRequest,
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    service: Annotated[RagService, Depends(get_rag_service)],
) -> dict:
    return await service.query(payload, session.user.user_id, session.user.role.value)


@router.get("/analytics", dependencies=[Depends(require_security_admin)])
async def rag_analytics(
    service: Annotated[RagService, Depends(get_rag_service)],
) -> dict:
    return service.analytics()
