from fastapi import APIRouter

from app.api.routes import (
    abuse,
    access,
    alerts,
    audit,
    auth,
    demo,
    files,
    gateway,
    health,
    operations,
    policy,
    rag,
    redteam,
    reports,
    security,
)

api_router = APIRouter()
api_router.include_router(health.router, tags=["system"])
api_router.include_router(auth.router, prefix="/auth", tags=["authentication"])
api_router.include_router(security.router, prefix="/security", tags=["security"])
api_router.include_router(audit.router, prefix="/audit", tags=["audit"])
api_router.include_router(policy.router, prefix="/policy", tags=["policy"])
api_router.include_router(redteam.router, prefix="/redteam", tags=["redteam"])
api_router.include_router(files.router, prefix="/files", tags=["files"])
api_router.include_router(access.router, prefix="/access", tags=["access-control"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
api_router.include_router(gateway.router, prefix="/gateway", tags=["secure-gateway"])
api_router.include_router(reports.router, prefix="/reports", tags=["reports"])
api_router.include_router(abuse.router, prefix="/abuse", tags=["abuse-protection"])
api_router.include_router(demo.router, prefix="/demo", tags=["demo-data"])
api_router.include_router(operations.router, prefix="/operations", tags=["security-operations"])
api_router.include_router(rag.router, prefix="/rag", tags=["secure-rag"])
