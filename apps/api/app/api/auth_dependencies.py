from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.models.access import CampusRole
from app.models.auth import AuthenticatedUser
from app.services.auth import AuthenticationError, AuthStore, get_auth_store

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedSession:
    user: AuthenticatedUser
    jti: str


def get_current_session(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> AuthenticatedSession:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="请先登录",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        user, jti = store.authenticate(credentials.credentials)
        return AuthenticatedSession(user, jti)
    except AuthenticationError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(error),
            headers={"WWW-Authenticate": "Bearer"},
        ) from error


def require_security_admin(
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
) -> AuthenticatedSession:
    if session.user.role != CampusRole.SECURITY_ADMIN:
        raise HTTPException(status_code=403, detail="只有安全管理员可以执行该操作")
    return session
