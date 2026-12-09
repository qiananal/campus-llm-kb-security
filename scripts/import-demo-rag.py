import asyncio
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "apps" / "api"))

from app.models.rag import KnowledgeBaseCreate  # noqa: E402
from app.services.rag import RagError, RagService  # noqa: E402


async def main() -> None:
    service = RagService()
    bases = service.list_knowledge_bases("bootstrap-admin", "security_admin")
    knowledge_base = next((item for item in bases if item["name"] == "高校研究生公开知识库"), None)
    if knowledge_base is None:
        knowledge_base = service.create_knowledge_base(
            KnowledgeBaseCreate(
                name="高校研究生公开知识库",
                description="公开培养制度、教学通知、招生简章与办事指南",
                visibility="public",
            ),
            "bootstrap-admin",
        )
    folder = PROJECT_ROOT / "demo_documents"
    allowed = {".pdf", ".docx", ".txt", ".md"}
    files = sorted(path for path in folder.iterdir() if path.suffix.lower() in allowed)
    print(f"目标知识库：{knowledge_base['name']}，待检查 {len(files)} 份文档")
    for index, path in enumerate(files, 1):
        print(f"[{index}/{len(files)}] {path.name}", flush=True)
        try:
            document = await service.ingest(
                knowledge_base["id"], path.name, path.read_bytes(), "bootstrap-admin", max_pages=50
            )
            print(
                f"  -> {document['status']}，{document['page_count']} 页，"
                f"{document['chunk_count']} 分块，OCR={bool(document['used_ocr'])}",
                flush=True,
            )
        except RagError as error:
            print(f"  -> failed：{error}", flush=True)
    print("演示知识库导入完成。")


if __name__ == "__main__":
    asyncio.run(main())
