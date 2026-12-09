from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.models.access import CampusRole, ResourceType


class GatewayChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20_000)
    subject_id: str = Field(default="demo-user", min_length=1, max_length=64)
    role: CampusRole = CampusRole.STUDENT
    resource_type: ResourceType = ResourceType.PUBLIC_NOTICE
    owner_id: str | None = Field(default=None, max_length=64)
    scopes: list[str] = Field(default_factory=list, max_length=50)
    trusted_context: str | None = Field(default=None, max_length=20_000, exclude=True)


class GatewayTraceStep(BaseModel):
    stage: str
    status: str
    decision: str
    latency_ms: int = Field(ge=0)
    detail: str


class GatewayChatResponse(BaseModel):
    request_id: UUID = Field(default_factory=uuid4)
    decision: Literal["allow", "redact", "block", "error"]
    stopped_at: str | None = None
    answer: str | None = None
    provider: str
    model: str
    total_latency_ms: int = Field(ge=0)
    trace: list[GatewayTraceStep]
