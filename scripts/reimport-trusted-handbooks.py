import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from app.services.rag import RagService  # noqa: E402


async def main() -> None:
    service = RagService()
    kb = next(x for x in service.list_knowledge_bases("bootstrap-admin", "security_admin") if x["name"] == "高校研究生公开知识库")
    old = [d for d in service.list_documents(kb["id"]) if d["filename"].startswith("湖南农业大学研究生手册_")]
    for document in old:
        service.delete_document(document["id"])
    files = sorted((ROOT / "demo_documents").glob("湖南农业大学研究生手册_*.pdf"))
    for path in files:
        document = await service.ingest(kb["id"], path.name, path.read_bytes(), "bootstrap-admin", max_pages=50)
        print(f"{path.name}: {document['status']}, chunks={document['chunk_count']}, review={document['error']}")


if __name__ == "__main__":
    asyncio.run(main())
