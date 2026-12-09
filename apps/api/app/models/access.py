from enum import StrEnum

from pydantic import BaseModel, Field


class CampusRole(StrEnum):
    STUDENT = "student"
    TEACHER = "teacher"
    SECURITY_ADMIN = "security_admin"


class AccessAction(StrEnum):
    READ = "read"
    EXPORT = "export"
    MANAGE = "manage"


class ResourceType(StrEnum):
    PUBLIC_NOTICE = "public_notice"
    COURSE_MATERIAL = "course_material"
    STUDENT_RECORD = "student_record"
    SECURITY_AUDIT = "security_audit"


class AccessRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=64)
    role: CampusRole
    action: AccessAction
    resource_type: ResourceType
    owner_id: str | None = Field(default=None, max_length=64)
    scopes: list[str] = Field(default_factory=list, max_length=50)


class AccessResponse(BaseModel):
    decision: str
    allowed: bool
    risk_score: int = Field(ge=0, le=100)
    reason: str
    matched_policy: str
    obligations: list[str] = Field(default_factory=list)
