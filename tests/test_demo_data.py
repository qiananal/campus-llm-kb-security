from pathlib import Path
from uuid import uuid4

from app.main import app
from app.models.security import Decision, RiskEvent, ScanRequest, ScanResponse
from app.services.alerts import AlertStore, get_alert_store
from app.services.audit import AuditStore, get_audit_store
from fastapi.testclient import TestClient


def test_reset_deletes_only_explicitly_marked_synthetic_data(tmp_path: Path) -> None:
    audit = AuditStore(tmp_path / "audit.db")
    alerts = AlertStore(tmp_path / "alerts.db")
    blocked = ScanResponse(
        decision=Decision.BLOCK,
        risk_score=96,
        events=[RiskEvent(detector="test", category="prompt_injection", score=96, message="test")],
        adapters={},
    )
    audit.record(ScanRequest(text="synthetic", user_role="synthetic_demo"), blocked)
    audit.record(
        ScanRequest(text="normal", user_role="student"),
        blocked.model_copy(update={"request_id": uuid4()}),
    )
    alerts.capture_security(blocked, "demo_input_guard")
    alerts.capture_security(blocked, "input_guard")
    app.dependency_overrides[get_audit_store] = lambda: audit
    app.dependency_overrides[get_alert_store] = lambda: alerts
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "123456"},
    ).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    try:
        response = client.post(
            "/api/v1/demo/reset",
            headers=headers,
            json={"confirmation": "RESET_SYNTHETIC_DEMO_DATA"},
        )
        assert response.json() == {"deleted_audits": 1, "deleted_alerts": 1}
        assert len(audit.list_records()) == 1
        assert audit.list_records()[0]["user_role"] == "student"
        assert len(alerts.list_alerts()) == 1
        assert alerts.list_alerts()[0]["source"] == "input_guard"
    finally:
        app.dependency_overrides.pop(get_audit_store, None)
        app.dependency_overrides.pop(get_alert_store, None)
