from typing import Literal

from pydantic import BaseModel, Field

from app.models.access import ResourceType


class IncidentAction(BaseModel):
    action: Literal["assign", "investigate", "contain", "resolve", "close", "reopen"]
    note: str = Field(default="", max_length=2000)
    assignee: str | None = Field(default=None, max_length=100)


class ConversationCreate(BaseModel):
    title: str = Field(default="新安全会话", min_length=1, max_length=100)


class ConversationMessage(BaseModel):
    prompt: str = Field(min_length=1, max_length=20_000)
    resource_type: ResourceType = ResourceType.PUBLIC_NOTICE
    owner_id: str | None = Field(default=None, max_length=64)


class ReplayRequest(BaseModel):
    message_id: str
