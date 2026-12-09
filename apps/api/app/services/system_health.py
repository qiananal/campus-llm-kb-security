import asyncio
import socket
import time
from dataclasses import asdict, dataclass
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.core.config import settings
from app.integrations.file_scan import YaraAdapter
from app.integrations.presidio import PresidioAdapter
from app.services.audit import AuditStore, get_audit_store


@dataclass(frozen=True)
class ComponentHealth:
    name: str
    status: str
    latency_ms: int
    detail: str


class SystemHealthService:
    async def inspect(self) -> dict:
        checks = await asyncio.gather(
            self._local("api", "FastAPI 主服务运行正常"),
            self._presidio(),
            self._yara(),
            self._clamav(),
            self._llm_guard(),
            self._audit(),
        )
        unavailable = sum(check.status == "unavailable" for check in checks)
        return {
            "status": "healthy" if unavailable == 0 else "degraded",
            "summary": {
                "total": len(checks),
                "healthy": sum(check.status == "healthy" for check in checks),
                "unavailable": unavailable,
            },
            "components": [asdict(check) for check in checks],
        }

    async def _local(self, name: str, detail: str) -> ComponentHealth:
        return ComponentHealth(name, "healthy", 0, detail)

    async def _presidio(self) -> ComponentHealth:
        return await self._timed_sync(
            "presidio", lambda: (PresidioAdapter(), "中文高校敏感信息识别器已加载")
        )

    async def _yara(self) -> ComponentHealth:
        return await self._timed_sync(
            "yara", lambda: (YaraAdapter(), "YARA 文件安全规则已编译")
        )

    async def _audit(self) -> ComponentHealth:
        def check() -> tuple[object, str]:
            store: AuditStore = get_audit_store()
            store.summary()
            return store, "SQLite 安全审计读写链路正常"

        return await self._timed_sync("audit", check)

    async def _clamav(self) -> ComponentHealth:
        started = time.perf_counter()
        try:
            response = await asyncio.to_thread(self._clamav_ping)
            if response != "PONG":
                raise RuntimeError(f"unexpected response: {response}")
            return ComponentHealth(
                "clamav", "healthy", self._elapsed(started), "ClamAV 病毒引擎可用"
            )
        except (OSError, RuntimeError) as error:
            return ComponentHealth("clamav", "unavailable", self._elapsed(started), str(error))

    def _clamav_ping(self) -> str:
        with socket.create_connection(
            (settings.clamav_host, settings.clamav_port), timeout=2
        ) as connection:
            connection.sendall(b"zPING\0")
            return connection.recv(64).rstrip(b"\0").decode(errors="replace")

    async def _llm_guard(self) -> ComponentHealth:
        started = time.perf_counter()
        parsed = urlsplit(settings.llm_guard_url)
        health_url = urlunsplit((parsed.scheme, parsed.netloc, "/health", "", ""))
        try:
            async with httpx.AsyncClient(timeout=2) as client:
                response = await client.get(health_url)
                response.raise_for_status()
            return ComponentHealth(
                "llm_guard", "healthy", self._elapsed(started), "LLM Guard ONNX 模型可用"
            )
        except httpx.HTTPError as error:
            detail = str(error) or error.__class__.__name__
            return ComponentHealth("llm_guard", "unavailable", self._elapsed(started), detail)

    async def _timed_sync(self, name: str, check) -> ComponentHealth:
        started = time.perf_counter()
        try:
            _, detail = await asyncio.to_thread(check)
            return ComponentHealth(name, "healthy", self._elapsed(started), detail)
        except Exception as error:  # health endpoint reports failures instead of propagating them
            return ComponentHealth(name, "unavailable", self._elapsed(started), str(error))

    @staticmethod
    def _elapsed(started: float) -> int:
        return round((time.perf_counter() - started) * 1000)


@lru_cache
def get_system_health_service() -> SystemHealthService:
    return SystemHealthService()
