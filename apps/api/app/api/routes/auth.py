from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.auth_dependencies import AuthenticatedSession, get_current_session
from app.core.config import settings
from app.models.auth import AuthenticatedUser, LoginRequest, LoginResponse
from app.services.abuse import (
    AbuseProtectionStore,
    RateLimitExceeded,
    get_abuse_protection_store,
)
from app.services.auth import AuthenticationError, AuthStore, get_auth_store

router = APIRouter()


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    store: Annotated[AuthStore, Depends(get_auth_store)],
    abuse: Annotated[AbuseProtectionStore, Depends(get_abuse_protection_store)],
) -> LoginResponse:
    identifier = f"ip:{request.client.host if request.client else 'unknown'}"
    try:
        abuse.check_rate(
            identifier,
            "login",
            settings.login_rate_limit_per_5_minutes,
            300,
        )
    except RateLimitExceeded as error:
        raise HTTPException(
            status_code=429,
            detail=str(error),
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    try:
        return store.login(payload.username, payload.password)
    except AuthenticationError as error:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(error)) from error


@router.get("/me", response_model=AuthenticatedUser)
async def current_user(
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
) -> AuthenticatedUser:
    return session.user


@router.post("/logout", status_code=204)
async def logout(
    session: Annotated[AuthenticatedSession, Depends(get_current_session)],
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> None:
    store.logout(session.jti)
