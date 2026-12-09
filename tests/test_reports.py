from pathlib import Path

from app.main import app
from app.models.security import Decision, RiskEvent, ScanRequest, ScanResponse
from app.services.alerts import AlertStore
from app.services.analytics import SecurityAnalyticsService, get_security_analytics_service
from app.services.audit import AuditStore
from fastapi.testclient import TestClient


def build_client(tmp_path: Path) -> tuple[TestClient, SecurityAnalyticsService]:
    audit = AuditStore(tmp_path / "audit.db")
    alerts = AlertStore(tmp_path / "alerts.db")
    safe = ScanResponse(decision=Decision.ALLOW, risk_score=0, events=[], adapters={})
    blocked = ScanResponse(
        decision=Decision.BLOCK,
        risk_score=96,
        events=[
            RiskEvent(
                detector="llm_guard",
                category="prompt_injection",
                score=96,
                message="synthetic",
            )
        ],
        adapters={"llm_guard": "active"},
    )
    audit.record(ScanRequest(text="正常问题"), safe)
    audit.record(ScanRequest(text="合成攻击，不应出现在报告"), blocked)
    alerts.capture_security(blocked, "input_guard")
    service = SecurityAnalyticsService(audit, alerts)
    app.dependency_overrides[get_security_analytics_service] = lambda: service
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "123456"},
    ).json()
    client.headers.update({"Authorization": f"Bearer {login['access_token']}"})
    return client, service


def clear_override() -> None:
    app.dependency_overrides.pop(get_security_analytics_service, None)


def test_analytics_contains_posture_trend_and_risk_distribution(tmp_path: Path) -> None:
    client, _ = build_client(tmp_path)
    try:
        response = client.get("/api/v1/reports/analytics")
        body = response.json()
        assert response.status_code == 200
        assert 0 <= body["overview"]["posture_score"] <= 100
        assert body["overview"]["total_scans"] == 2
        assert body["decisions"]["block"] == 1
        assert len(body["daily_trend"]) == 7
        assert body["top_risks"][0]["category"] == "prompt_injection"
    finally:
        clear_override()


def test_csv_report_has_excel_bom_and_no_original_attack(tmp_path: Path) -> None:
    client, _ = build_client(tmp_path)
    try:
        response = client.get("/api/v1/reports/export.csv")
        assert response.status_code == 200
        assert response.content.startswith(b"\xef\xbb\xbf")
        assert "安全态势分" in response.content.decode("utf-8-sig")
        assert "合成攻击，不应出现在报告" not in response.content.decode("utf-8-sig")
        assert "attachment" in response.headers["content-disposition"]
    finally:
        clear_override()


def test_html_report_is_printable_and_privacy_safe(tmp_path: Path) -> None:
    client, _ = build_client(tmp_path)
    try:
        response = client.get("/api/v1/reports/export.html")
        assert response.status_code == 200
        assert "window.print()" in response.text
        assert "高校知识库大模型安全态势报告" in response.text
        assert "合成攻击，不应出现在报告" not in response.text
    finally:
        clear_override()


def test_reports_require_security_admin(tmp_path: Path) -> None:
    client, _ = build_client(tmp_path)
    try:
        student = TestClient(app)
        login = student.post(
            "/api/v1/auth/login",
            json={"username": "student001", "password": "Student@2026"},
        ).json()
        response = student.get(
            "/api/v1/reports/analytics",
            headers={"Authorization": f"Bearer {login['access_token']}"},
        )
        assert response.status_code == 403
    finally:
        clear_override()
