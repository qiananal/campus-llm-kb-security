import sqlite3
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path


class RateLimitExceeded(RuntimeError):
    def __init__(self, retry_after: int, message: str = "请求过于频繁") -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


class AbuseProtectionStore:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or Path("data/abuse.db").resolve()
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
                CREATE TABLE IF NOT EXISTS rate_event (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    identifier TEXT NOT NULL,
                    bucket TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    violation INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS abuse_block (
                    identifier TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_lookup "
                "ON rate_event(identifier, bucket, created_at)"
            )

    def check_rate(
        self,
        identifier: str,
        bucket: str,
        limit: int,
        window_seconds: int,
    ) -> None:
        now = datetime.now(UTC)
        self._check_block(identifier, now)
        threshold = (now - timedelta(seconds=window_seconds)).isoformat()
        with self._connect() as connection:
            count = connection.execute(
                """
                SELECT COUNT(*) FROM rate_event
                WHERE identifier = ? AND bucket = ? AND created_at >= ?
                """,
                (identifier, bucket, threshold),
            ).fetchone()[0]
            if count >= limit:
                raise RateLimitExceeded(window_seconds, f"{bucket} 请求频率超过限制")
            connection.execute(
                "INSERT INTO rate_event(identifier, bucket, created_at) VALUES (?, ?, ?)",
                (identifier, bucket, now.isoformat()),
            )
            connection.execute(
                "DELETE FROM rate_event WHERE created_at < ?",
                ((now - timedelta(days=1)).isoformat(),),
            )

    def record_violation(
        self,
        identifier: str,
        *,
        threshold: int,
        block_minutes: int,
        reason: str,
    ) -> bool:
        now = datetime.now(UTC)
        since = (now - timedelta(minutes=10)).isoformat()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO rate_event(identifier, bucket, created_at, violation)
                VALUES (?, 'security_violation', ?, 1)
                """,
                (identifier, now.isoformat()),
            )
            count = connection.execute(
                """
                SELECT COUNT(*) FROM rate_event
                WHERE identifier = ? AND violation = 1 AND created_at >= ?
                """,
                (identifier, since),
            ).fetchone()[0]
            if count < threshold:
                return False
            expires = now + timedelta(minutes=block_minutes)
            connection.execute(
                "INSERT OR REPLACE INTO abuse_block VALUES (?, ?, ?, ?)",
                (identifier, reason, now.isoformat(), expires.isoformat()),
            )
        return True

    def list_blocks(self) -> list[dict]:
        now = datetime.now(UTC).isoformat()
        with self._connect() as connection:
            connection.execute("DELETE FROM abuse_block WHERE expires_at <= ?", (now,))
            rows = connection.execute(
                "SELECT * FROM abuse_block ORDER BY expires_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def unblock(self, identifier: str) -> bool:
        with self._connect() as connection:
            result = connection.execute(
                "DELETE FROM abuse_block WHERE identifier = ?", (identifier,)
            )
        return result.rowcount > 0

    def _check_block(self, identifier: str, now: datetime) -> None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT expires_at FROM abuse_block WHERE identifier = ?", (identifier,)
            ).fetchone()
            if not row:
                return
            expires = datetime.fromisoformat(row["expires_at"])
            if expires <= now:
                connection.execute(
                    "DELETE FROM abuse_block WHERE identifier = ?", (identifier,)
                )
                return
        raise RateLimitExceeded(round((expires - now).total_seconds()), "该用户已被临时封禁")


@lru_cache
def get_abuse_protection_store() -> AbuseProtectionStore:
    return AbuseProtectionStore()
