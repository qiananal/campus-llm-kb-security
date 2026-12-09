from typing import Literal

from pydantic import BaseModel, Field, field_validator


class SecurityPolicy(BaseModel):
    presidio_enabled: bool = True
    prompt_injection_enabled: bool = True
    prompt_injection_threshold: int = Field(default=70, ge=1, le=100)
    pii_action: Literal["redact", "block", "review"] = "redact"
    exact_allowlist: list[str] = Field(default_factory=list, max_length=100)
    output_block_threshold: int = Field(default=85, ge=1, le=100)
    yara_enabled: bool = True
    clamav_enabled: bool = True
    file_fail_closed: bool = False
    dangerous_extensions: list[str] = Field(
        default_factory=lambda: [
            ".bat", ".cmd", ".com", ".dll", ".exe", ".hta",
            ".js", ".msi", ".ps1", ".scr", ".vbs",
        ],
        max_length=100,
    )
    gateway_rate_limit_per_minute: int = Field(default=20, ge=1, le=1000)
    attack_auto_block_threshold: int = Field(default=3, ge=1, le=100)
    attack_block_minutes: int = Field(default=15, ge=1, le=1440)

    @field_validator("exact_allowlist")
    @classmethod
    def normalize_allowlist(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(value.strip() for value in values if value.strip()))

    @field_validator("dangerous_extensions")
    @classmethod
    def normalize_extensions(cls, values: list[str]) -> list[str]:
        normalized = []
        for value in values:
            extension = value.strip().lower()
            if extension and not extension.startswith("."):
                extension = f".{extension}"
            if extension:
                normalized.append(extension)
        return list(dict.fromkeys(normalized))
