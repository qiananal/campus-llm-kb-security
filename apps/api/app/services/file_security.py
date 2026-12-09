import hashlib
from functools import lru_cache
from pathlib import Path

from app.integrations.file_scan import ClamAVAdapter, FileScanResult, YaraAdapter
from app.models.policy import SecurityPolicy


class FileSecurityService:
    dangerous_extensions = {
        ".bat",
        ".cmd",
        ".com",
        ".dll",
        ".exe",
        ".hta",
        ".js",
        ".msi",
        ".ps1",
        ".scr",
        ".vbs",
    }

    def __init__(self) -> None:
        self.yara = YaraAdapter()
        self.clamav = ClamAVAdapter()

    async def scan(
        self, filename: str, content: bytes, policy: SecurityPolicy | None = None
    ) -> dict:
        policy = policy or SecurityPolicy()
        yara_result = (
            await self.yara.scan(content)
            if policy.yara_enabled
            else FileScanResult(True, "yara", "disabled by policy", available=False)
        )
        clamav_result = (
            await self.clamav.scan(content)
            if policy.clamav_enabled
            else FileScanResult(True, "clamav", "disabled by policy", available=False)
        )
        dangerous_extension = (
            Path(filename).suffix.lower() in policy.dangerous_extensions
        )
        unavailable_block = (
            policy.file_fail_closed
            and policy.clamav_enabled
            and not clamav_result.available
        )
        malicious = not clamav_result.clean or unavailable_block
        suspicious = not yara_result.clean or dangerous_extension
        decision = "block" if malicious else "review" if suspicious else "allow"
        return {
            "filename": Path(filename).name,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "decision": decision,
            "clean": decision == "allow",
            "extension_risk": dangerous_extension,
            "matches": list(dict.fromkeys((*yara_result.matches, *clamav_result.matches))),
            "engines": [
                {
                    "name": result.engine,
                    "available": result.available,
                    "clean": result.clean,
                    "details": result.details,
                    "matches": list(result.matches),
                }
                for result in (yara_result, clamav_result)
            ],
        }


@lru_cache
def get_file_security_service() -> FileSecurityService:
    return FileSecurityService()
