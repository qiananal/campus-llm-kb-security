import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from app.models.security import ScanRequest, ScanResponse


class AuditStore:
    """Local audit trail which never persists the original sensitive text."""

    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or Path("data/audit.db").resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS security_audit (
                    request_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    user_role TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    categories TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    text_hash TEXT NOT NULL,
                    safe_preview TEXT NOT NULL
                )
                """
            )

    def record(self, request: ScanRequest, response: ScanResponse) -> None:
        preview = response.sanitized_text or ("[已阻断]" if response.events else request.text[:120])
        categories = sorted({event.category for event in response.events})
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO security_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(response.request_id),
                    datetime.now(UTC).isoformat(),
                    request.user_role,
                    response.decision.value,
                    response.risk_score,
                    json.dumps(categories, ensure_ascii=False),
                    len(response.events),
                    hashlib.sha256(request.text.encode()).hexdigest(),
                    preview[:120],
                ),
            )

    def list_records(self, limit: int = 50) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM security_audit ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        records = [dict(row) for row in rows]
        for record in records:
            record["categories"] = json.loads(record["categories"])
        return records

    def summary(self) -> dict:
        with self._connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM security_audit").fetchone()[0]
            rows = connection.execute(
                "SELECT decision, COUNT(*) count FROM security_audit GROUP BY decision"
            ).fetchall()
            average = connection.execute(
                "SELECT COALESCE(AVG(risk_score), 0) FROM security_audit"
            ).fetchone()[0]
        decisions = {row["decision"]: row["count"] for row in rows}
        return {"total": total, "average_risk": round(average, 1), "decisions": decisions}

    def delete_synthetic_demo(self) -> int:
        with self._connect() as connection:
            result = connection.execute(
                "DELETE FROM security_audit WHERE user_role = 'synthetic_demo'"
            )
        return result.rowcount


@lru_cache
def get_audit_store() -> AuditStore:
    return AuditStore()
