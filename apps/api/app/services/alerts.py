import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

from app.models.access import AccessRequest, AccessResponse
from app.models.alert import AlertUpdate
from app.models.security import ScanResponse


class AlertStore:
    """Persistent alert lifecycle store without original prompts or sensitive files."""

    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or Path("data/alerts.db").resolve()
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
                CREATE TABLE IF NOT EXISTS security_alert (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL,
                    occurrences INTEGER NOT NULL,
                    details TEXT NOT NULL,
                    resolution TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_alert_updated ON security_alert(updated_at)"
            )

    def capture_security(self, response: ScanResponse, source: str) -> str | None:
        if response.decision.value != "block" and response.risk_score < 85:
            return None
        categories = sorted({event.category for event in response.events})
        category = categories[0] if categories else "security_policy"
        return self._capture(
            source=source,
            title="检测到高风险大模型安全事件",
            category=category,
            risk_score=response.risk_score,
            details={"categories": categories, "event_count": len(response.events)},
        )

    def capture_file(self, result: dict) -> str | None:
        if result["decision"] == "allow":
            return None
        matches = result.get("matches", [])
        return self._capture(
            source="file_scan",
            title="文件扫描发现恶意或可疑内容",
            category=matches[0] if matches else "dangerous_extension",
            risk_score=100 if result["decision"] == "block" else 70,
            details={
                "sha256_prefix": result["sha256"][:16],
                "matches": matches,
                "extension_risk": result["extension_risk"],
            },
        )

    def capture_access(self, request: AccessRequest, response: AccessResponse) -> str | None:
        if response.allowed or response.risk_score < 90:
            return None
        return self._capture(
            source="access_control",
            title="检测到高校数据越权访问",
            category=response.matched_policy,
            risk_score=response.risk_score,
            details={
                "role": request.role.value,
                "action": request.action.value,
                "resource_type": request.resource_type.value,
            },
        )

    def capture_rag(self, filename: str, category: str, risk_score: int) -> str:
        return self._capture(
            source="rag_ingestion",
            title="知识库文档被安全策略阻断",
            category=category,
            risk_score=risk_score,
            details={"filename_hash": hashlib.sha256(filename.encode()).hexdigest()[:16]},
        )

    def _capture(
        self,
        *,
        source: str,
        title: str,
        category: str,
        risk_score: int,
        details: dict,
    ) -> str:
        fingerprint = hashlib.sha256(f"{source}:{category}".encode()).hexdigest()
        now = datetime.now(UTC).isoformat()
        with self._connect() as connection:
            existing = connection.execute(
                """
                SELECT id FROM security_alert
                WHERE fingerprint = ? AND status IN ('open', 'investigating')
                ORDER BY updated_at DESC LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
            if existing:
                connection.execute(
                    """
                    UPDATE security_alert
                    SET updated_at = ?, occurrences = occurrences + 1,
                        risk_score = MAX(risk_score, ?), details = ?
                    WHERE id = ?
                    """,
                    (now, risk_score, json.dumps(details, ensure_ascii=False), existing["id"]),
                )
                return existing["id"]
            alert_id = str(uuid4())
            connection.execute(
                "INSERT INTO security_alert VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert_id,
                    now,
                    now,
                    source,
                    self._severity(risk_score),
                    "open",
                    title,
                    category,
                    risk_score,
                    fingerprint,
                    1,
                    json.dumps(details, ensure_ascii=False),
                    "",
                ),
            )
        return alert_id

    def list_alerts(self, limit: int = 100, status: str | None = None) -> list[dict]:
        query = "SELECT * FROM security_alert"
        parameters: tuple = ()
        if status:
            query += " WHERE status = ?"
            parameters = (status,)
        query += " ORDER BY updated_at DESC LIMIT ?"
        parameters += (limit,)
        with self._connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [self._serialize(row) for row in rows]

    def update(self, alert_id: str, update: AlertUpdate) -> dict | None:
        with self._connect() as connection:
            result = connection.execute(
                """
                UPDATE security_alert SET status = ?, resolution = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    update.status.value,
                    update.resolution.strip(),
                    datetime.now(UTC).isoformat(),
                    alert_id,
                ),
            )
            if result.rowcount == 0:
                return None
            row = connection.execute(
                "SELECT * FROM security_alert WHERE id = ?", (alert_id,)
            ).fetchone()
        return self._serialize(row)

    def summary(self) -> dict:
        with self._connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM security_alert").fetchone()[0]
            open_count = connection.execute(
                "SELECT COUNT(*) FROM security_alert WHERE status IN ('open', 'investigating')"
            ).fetchone()[0]
            critical = connection.execute(
                "SELECT COUNT(*) FROM security_alert WHERE severity = 'critical'"
            ).fetchone()[0]
            by_source = connection.execute(
                "SELECT source, COUNT(*) count FROM security_alert GROUP BY source"
            ).fetchall()
        return {
            "total": total,
            "active": open_count,
            "critical": critical,
            "by_source": {row["source"]: row["count"] for row in by_source},
        }

    def delete_synthetic_demo(self) -> int:
        with self._connect() as connection:
            result = connection.execute(
                "DELETE FROM security_alert WHERE source LIKE 'demo_%'"
            )
        return result.rowcount

    @staticmethod
    def _serialize(row: sqlite3.Row) -> dict:
        item = dict(row)
        item["details"] = json.loads(item["details"])
        item.pop("fingerprint", None)
        return item

    @staticmethod
    def _severity(risk_score: int) -> str:
        if risk_score >= 95:
            return "critical"
        if risk_score >= 85:
            return "high"
        if risk_score >= 60:
            return "medium"
        return "low"


@lru_cache
def get_alert_store() -> AlertStore:
    return AlertStore()
