import asyncio
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

import yara

from app.core.config import settings


@dataclass(frozen=True)
class FileScanResult:
    clean: bool
    engine: str
    details: str
    matches: tuple[str, ...] = ()
    available: bool = True


class ClamAVAdapter:
    async def scan(self, content: bytes) -> FileScanResult:
        return await asyncio.to_thread(self._scan_sync, content)

    def _scan_sync(self, content: bytes) -> FileScanResult:
        try:
            with socket.create_connection(
                (settings.clamav_host, settings.clamav_port),
                timeout=settings.clamav_timeout_seconds,
            ) as connection:
                connection.sendall(b"zINSTREAM\0")
                for offset in range(0, len(content), 64 * 1024):
                    chunk = content[offset : offset + 64 * 1024]
                    connection.sendall(struct.pack("!I", len(chunk)) + chunk)
                connection.sendall(struct.pack("!I", 0))
                response = connection.recv(4096).rstrip(b"\0").decode(errors="replace")
            infected = " FOUND" in response
            matches = (response.split(":", 1)[-1].replace("FOUND", "").strip(),) if infected else ()
            return FileScanResult(not infected, "clamav", response, matches)
        except OSError as error:
            return FileScanResult(
                True,
                "clamav",
                f"service unavailable: {error}",
                available=False,
            )


class YaraAdapter:
    def __init__(self, rules_path: Path | None = None) -> None:
        project_root = Path(__file__).resolve().parents[4]
        configured_path = Path(settings.yara_rules_path)
        path = rules_path or (
            configured_path
            if configured_path.is_absolute()
            else project_root / configured_path
        )
        self.rules = yara.compile(source=path.read_text(encoding="utf-8"))

    async def scan(self, content: bytes) -> FileScanResult:
        matches = await asyncio.to_thread(self.rules.match, data=content, timeout=5)
        names = tuple(match.rule for match in matches)
        return FileScanResult(
            clean=not names,
            engine="yara",
            details="clean" if not names else f"matched: {', '.join(names)}",
            matches=names,
        )
