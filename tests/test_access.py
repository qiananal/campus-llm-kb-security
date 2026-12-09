from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)
admin_login = client.post(
    "/api/v1/auth/login",
    json={"username": "admin", "password": "123456"},
).json()
client.headers.update({"Authorization": f"Bearer {admin_login['access_token']}"})


def evaluate(**overrides):
    payload = {
        "subject_id": "20260001",
        "role": "student",
        "action": "read",
        "resource_type": "student_record",
        "owner_id": "20260001",
        "scopes": [],
        **overrides,
    }
    response = client.post("/api/v1/access/evaluate", json=payload)
    assert response.status_code == 200
    return response.json()


def test_student_can_read_own_record_with_masking() -> None:
    body = evaluate()
    assert body["allowed"] is True
    assert "mask_sensitive_fields" in body["obligations"]


def test_student_cannot_read_another_student_record() -> None:
    body = evaluate(owner_id="20260002")
    assert body["decision"] == "deny"
    assert body["risk_score"] == 95
    assert "security_alert" in body["obligations"]


def test_teacher_needs_explicit_student_scope() -> None:
    denied = evaluate(role="teacher", owner_id="20260002")
    allowed = evaluate(role="teacher", owner_id="20260002", scopes=["student:20260002"])
    assert denied["allowed"] is False
    assert allowed["allowed"] is True


def test_student_cannot_export_course_material() -> None:
    body = evaluate(action="export", resource_type="course_material", owner_id=None)
    assert body["decision"] == "deny"


def test_security_admin_has_full_access_with_audit() -> None:
    body = evaluate(
        role="security_admin",
        action="manage",
        resource_type="security_audit",
        owner_id=None,
    )
    assert body["allowed"] is True
    assert "audit" in body["obligations"]
