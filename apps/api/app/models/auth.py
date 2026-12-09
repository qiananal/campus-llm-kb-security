from pydantic import BaseModel, Field

from app.models.access import CampusRole


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)


class AuthenticatedUser(BaseModel):
    user_id: str
    username: str
    display_name: str
    subject_id: str
    role: CampusRole
    scopes: list[str]


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: AuthenticatedUser
