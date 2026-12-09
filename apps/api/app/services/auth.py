import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

from app.core.config import settings
from app.models.access import CampusRole
from app.models.auth import AuthenticatedUser, LoginResponse


class AuthenticationError(RuntimeError):
    pass


class AuthStore:
    synthetic_accounts = (
        ("student001", "Student@2026", "合成学生", "20260001", "student", []),
        (
            "teacher001",
            "Teacher@2026",
            "合成教师",
            "T10001",
            "teacher",
            ["student:20260001", "student:20260002"],
        ),
        (
            "admin",
            "123456",
            "合成安全管理员",
            "A00001",
            "security_admin",
            ["security:manage"],
        ),
    )

    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or Path("data/auth.db").resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()
        self._seed_accounts()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_user (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    subject_id TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    active INTEGER NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_session (
                    jti TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    FOREIGN KEY(user_id) REFERENCES auth_user(id)
                )
                """
            )

    def _seed_accounts(self) -> None:
        with self._connect() as connection:
            for account in self.synthetic_accounts:
                username, password, display_name, subject_id, role, scopes = account
                exists = connection.execute(
                    "SELECT id FROM auth_user WHERE subject_id = ?", (subject_id,)
                ).fetchone()
                if exists:
                    # These are explicitly synthetic demo accounts. Keep an existing
                    # database aligned with the credentials declared above.
                    connection.execute(
                        """UPDATE auth_user SET username=?, display_name=?, role=?, scopes=?,
                        password_hash=?, active=1, failed_attempts=0, locked_until=NULL
                        WHERE id=?""",
                        (
                            username,
                            display_name,
                            role,
                            json.dumps(scopes),
                            self._hash_password(password),
                            exists["id"],
                        ),
                    )
                    continue
                connection.execute(
                    "INSERT INTO auth_user VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, NULL)",
                    (
                        str(uuid4()),
                        username,
                        display_name,
                        subject_id,
                        role,
                        json.dumps(scopes),
                        self._hash_password(password),
                    ),
                )

    def login(self, username: str, password: str) -> LoginResponse:
        username = username.strip().lower()
        now = datetime.now(UTC)
        with self._connect() as connection:
            user = connection.execute(
                "SELECT * FROM auth_user WHERE username = ?", (username,)
            ).fetchone()
            if user and user["locked_until"]:
                locked_until = datetime.fromisoformat(user["locked_until"])
                if locked_until > now:
                    raise AuthenticationError("登录失败次数过多，请五分钟后重试")
            valid = bool(
                user
                and user["active"]
                and self._verify_password(password, user["password_hash"])
            )
            if not valid:
                if user:
                    attempts = user["failed_attempts"] + 1
                    locked_until = (
                        (now + timedelta(minutes=5)).isoformat() if attempts >= 5 else None
                    )
                    connection.execute(
                        "UPDATE auth_user SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                        (0 if locked_until else attempts, locked_until, user["id"]),
                    )
                    connection.commit()
                raise AuthenticationError("用户名或密码错误")
            connection.execute(
                "UPDATE auth_user SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user["id"],),
            )
            expires = now + timedelta(minutes=settings.auth_token_minutes)
            jti = secrets.token_urlsafe(24)
            connection.execute(
                "INSERT INTO auth_session VALUES (?, ?, ?, NULL)",
                (jti, user["id"], expires.isoformat()),
            )
        authenticated = self._to_user(user)
        token = self._encode_token(authenticated, jti, now, expires)
        return LoginResponse(
            access_token=token,
            expires_in=settings.auth_token_minutes * 60,
            user=authenticated,
        )

    def authenticate(self, token: str) -> tuple[AuthenticatedUser, str]:
        payload = self._decode_token(token)
        now = datetime.now(UTC)
        if int(payload.get("exp", 0)) <= int(now.timestamp()):
            raise AuthenticationError("登录已过期，请重新登录")
        jti = str(payload.get("jti", ""))
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT u.* FROM auth_session s
                JOIN auth_user u ON u.id = s.user_id
                WHERE s.jti = ? AND s.revoked_at IS NULL AND u.active = 1
                """,
                (jti,),
            ).fetchone()
        if not row:
            raise AuthenticationError("登录会话无效或已退出")
        return self._to_user(row), jti

    def logout(self, jti: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE auth_session SET revoked_at = ? WHERE jti = ?",
                (datetime.now(UTC).isoformat(), jti),
            )

    @staticmethod
    def _hash_password(password: str) -> str:
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return f"scrypt$16384$8$1${salt.hex()}${digest.hex()}"

    @staticmethod
    def _verify_password(password: str, encoded: str) -> bool:
        try:
            _, n, r, p, salt_hex, digest_hex = encoded.split("$")
            candidate = hashlib.scrypt(
                password.encode(),
                salt=bytes.fromhex(salt_hex),
                n=int(n),
                r=int(r),
                p=int(p),
                dklen=32,
            )
            return hmac.compare_digest(candidate, bytes.fromhex(digest_hex))
        except (ValueError, TypeError):
            return False

    def _encode_token(
        self,
        user: AuthenticatedUser,
        jti: str,
        issued: datetime,
        expires: datetime,
    ) -> str:
        header = self._b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        payload = self._b64(
            json.dumps(
                {
                    "sub": user.user_id,
                    "username": user.username,
                    "role": user.role.value,
                    "jti": jti,
                    "iat": int(issued.timestamp()),
                    "exp": int(expires.timestamp()),
                },
                separators=(",", ":"),
            ).encode()
        )
        signature = self._sign(f"{header}.{payload}".encode())
        return f"{header}.{payload}.{signature}"

    def _decode_token(self, token: str) -> dict:
        try:
            header, payload, signature = token.split(".")
            expected = self._sign(f"{header}.{payload}".encode())
            if not hmac.compare_digest(signature, expected):
                raise AuthenticationError("登录令牌签名无效")
            data = json.loads(self._unb64(payload))
            if not isinstance(data, dict) or not data.get("jti"):
                raise AuthenticationError("登录令牌格式无效")
            return data
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise AuthenticationError("登录令牌格式无效") from error

    @staticmethod
    def _b64(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    @staticmethod
    def _unb64(value: str) -> str:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding).decode()

    @staticmethod
    def _sign(value: bytes) -> str:
        digest = hmac.new(settings.auth_secret_key.encode(), value, hashlib.sha256).digest()
        return AuthStore._b64(digest)

    @staticmethod
    def _to_user(row: sqlite3.Row) -> AuthenticatedUser:
        return AuthenticatedUser(
            user_id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            subject_id=row["subject_id"],
            role=CampusRole(row["role"]),
            scopes=json.loads(row["scopes"]),
        )


@lru_cache
def get_auth_store() -> AuthStore:
    return AuthStore()
