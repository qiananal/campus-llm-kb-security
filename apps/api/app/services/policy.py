import json
import sqlite3
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from app.models.policy import SecurityPolicy


class PolicyStore:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or Path("data/audit.db").resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS security_policy "
                "(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS security_policy_history (
                    version INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    value TEXT NOT NULL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database_path)

    def get(self) -> SecurityPolicy:
        with self._connect() as connection:
            row = connection.execute("SELECT value FROM security_policy WHERE id = 1").fetchone()
        return SecurityPolicy.model_validate_json(row[0]) if row else SecurityPolicy()

    def save(self, policy: SecurityPolicy) -> SecurityPolicy:
        value = json.dumps(policy.model_dump(), ensure_ascii=False)
        with self._connect() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO security_policy (id, value) VALUES (1, ?)", (value,)
            )
            connection.execute(
                "INSERT INTO security_policy_history(created_at, value) VALUES (?, ?)",
                (datetime.now(UTC).isoformat(), value),
            )
        return policy

    def history(self, limit: int = 20) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT version, created_at, value FROM security_policy_history
                ORDER BY version DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "version": row[0],
                "created_at": row[1],
                "policy": SecurityPolicy.model_validate_json(row[2]).model_dump(),
            }
            for row in rows
        ]

    def rollback(self, version: int) -> SecurityPolicy | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value FROM security_policy_history WHERE version = ?", (version,)
            ).fetchone()
        if row is None:
            return None
        return self.save(SecurityPolicy.model_validate_json(row[0]))


@lru_cache
def get_policy_store() -> PolicyStore:
    return PolicyStore()
