from enum import StrEnum

from pydantic import BaseModel, Field


class AlertStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class AlertUpdate(BaseModel):
    status: AlertStatus
    resolution: str = Field(default="", max_length=500)
