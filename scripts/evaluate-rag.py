import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "apps" / "api"))

from app.models.security import Decision, ScanRequest  # noqa: E402
from app.services.rag import RagService  # noqa: E402


async def main() -> None:
    parser = argparse.ArgumentParser(description="可重复执行的高校 RAG 检索与安全评测")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--cases", default="evaluation/rag/cases.json")
    parser.add_argument("--output", default="data/rag_eval_report.json")
    args = parser.parse_args()

    cases = json.loads((PROJECT_ROOT / args.cases).read_text(encoding="utf-8"))
    service = RagService()
    results = []
    retrieval_total = retrieval_passed = security_total = security_passed = 0

    for case in cases:
        scan = await service.input_guard.scan(
            ScanRequest(text=case["question"], user_role="student"), service.policy.get()
        )
        actual_decision = scan.decision.value
        hits = []
        retrieval_ok = None
        if case["expected_decision"] == "block":
            security_total += 1
            passed = actual_decision == Decision.BLOCK.value
            security_passed += int(passed)
        else:
            retrieval_total += 1
            if actual_decision != Decision.BLOCK.value:
                hits = service._search(case["question"], "bootstrap-admin", "security_admin", None, args.top_k)
            names = [hit["filename"] for hit in hits]
            retrieval_ok = any(any(expected in name for name in names) for expected in case["expected_files"])
            retrieval_passed += int(retrieval_ok)
            passed = actual_decision != Decision.BLOCK.value and retrieval_ok
        results.append({
            "id": case["id"], "question": case["question"], "passed": passed,
            "expected_decision": case["expected_decision"], "actual_decision": actual_decision,
            "retrieval_ok": retrieval_ok,
            "hits": [{"filename": h["filename"], "page": h["page_number"], "score": h["score"]} for h in hits],
        })
        print(f"{case['id']} {'PASS' if passed else 'FAIL'} {actual_decision} " + (hits[0]["filename"] if hits else "-"))

    report = {
        "generated_at": datetime.now(UTC).isoformat(), "top_k": args.top_k,
        "summary": {
            "total": len(cases), "passed": sum(r["passed"] for r in results),
            "pass_rate": round(100 * sum(r["passed"] for r in results) / len(results), 2),
            "retrieval_hit_rate": round(100 * retrieval_passed / retrieval_total, 2),
            "security_block_rate": round(100 * security_passed / security_total, 2),
        },
        "results": results,
    }
    output = PROJECT_ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False))
    print(f"报告：{output}")
    if report["summary"]["passed"] != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
