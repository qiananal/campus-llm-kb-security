from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class Decision(StrEnum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"
    REVIEW = "review"


class RiskEvent(BaseModel):
    detector: str
    category: str
    score: int = Field(ge=0, le=100)
    message: str
    evidence: str | None = None


class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    user_role: str = "student"
    context: dict[str, str] = Field(default_factory=dict)


class ScanResponse(BaseModel):
    request_id: UUID = Field(default_factory=uuid4)
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    events: list[RiskEvent]
    sanitized_text: str | None = None
    adapters: dict[str, str]
