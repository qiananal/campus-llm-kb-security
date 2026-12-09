import asyncio
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "apps" / "api"))

from app.models.rag import RagQueryRequest  # noqa: E402
from app.services.rag import RagService  # noqa: E402


async def main() -> None:
    service = RagService()
    analytics = service.analytics()
    response = await service.query(
        RagQueryRequest(question="研究生课程退补选的时间和流程是什么？", top_k=5),
        "bootstrap-admin",
        "security_admin",
    )
    safe_result = {
        "analytics": analytics,
        "decision": response["decision"],
        "answer": response["answer"],
        "citations": response["citations"],
        "trace": response["trace"],
        "latency_ms": response["latency_ms"],
    }
    print(json.dumps(safe_result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
