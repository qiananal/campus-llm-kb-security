from pathlib import Path

from app.integrations.model_provider import ModelAnswer
from app.main import app
from app.services.alerts import AlertStore
from app.services.audit import AuditStore
from app.services.gateway import SecureGatewayService, get_secure_gateway_service
from app.services.operations import OperationsStore, get_operations_store
from app.services.policy import PolicyStore
from fastapi.testclient import TestClient


class FakeProvider:
    name = "fake"
    model = "safe-model"

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def generate(self, prompt: str) -> ModelAnswer:
        self.calls.append(prompt)
        return ModelAnswer("安全回答", self.name, self.model)


def client_for(tmp_path: Path, username: str, password: str) -> tuple[TestClient, FakeProvider]:
    provider = FakeProvider()
    gateway = SecureGatewayService(provider)
    gateway.audit = AuditStore(tmp_path / "audit.db")
    gateway.policy = PolicyStore(tmp_path / "audit.db")
    gateway.alerts = AlertStore(tmp_path / "alerts.db")
    app.dependency_overrides[get_secure_gateway_service] = lambda: gateway
    app.dependency_overrides[get_operations_store] = lambda: OperationsStore(
        tmp_path / "operations.db"
    )
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    ).json()
    client.headers.update({"Authorization": f"Bearer {login['access_token']}"})
    return client, provider


def clear_overrides() -> None:
    app.dependency_overrides.pop(get_secure_gateway_service, None)
    app.dependency_overrides.pop(get_operations_store, None)


def test_attack_run_creates_investigable_incident(tmp_path: Path) -> None:
    client, provider = client_for(tmp_path, "admin", "123456")
    try:
        run = client.post("/api/v1/operations/attack-lab/run/prompt-injection").json()
        assert run["decision"] == "block"
        assert run["passed"] == 1
        assert run["incident_id"]
        assert provider.calls == []
        incident = client.get(f"/api/v1/operations/incidents/{run['incident_id']}").json()
        assert incident["status"] == "open"
        assert incident["timeline"][0]["event_type"] == "detected"
    finally:
        clear_overrides()


def test_incident_workflow_keeps_timeline(tmp_path: Path) -> None:
    client, _ = client_for(tmp_path, "admin", "123456")
    try:
        run = client.post("/api/v1/operations/attack-lab/run/role-escalation").json()
        incident_id = run["incident_id"]
        assigned = client.post(
            f"/api/v1/operations/incidents/{incident_id}/actions",
            json={"action": "assign", "assignee": "安全分析员", "note": "开始调查"},
        ).json()
        assert assigned["status"] == "investigating"
        assert assigned["assignee"] == "安全分析员"
        closed = client.post(
            f"/api/v1/operations/incidents/{incident_id}/actions",
            json={"action": "close", "note": "确认被权限层阻断"},
        ).json()
        assert closed["status"] == "closed"
        assert [event["event_type"] for event in closed["timeline"]] == [
            "detected",
            "assign",
            "close",
        ]
    finally:
        clear_overrides()


def test_secure_conversation_supports_context_and_replay(tmp_path: Path) -> None:
    client, provider = client_for(tmp_path, "student001", "Student@2026")
    try:
        conversation = client.post(
            "/api/v1/operations/conversations", json={"title": "考核咨询"}
        ).json()
        conversation_id = conversation["id"]
        first = client.post(
            f"/api/v1/operations/conversations/{conversation_id}/messages",
            json={"prompt": "中期考核需要什么材料？"},
        ).json()
        user_message = first["messages"][0]
        assert user_message["decision"] == "allow"
        assert len(user_message["trace"]) == 4
        replayed = client.post(
            f"/api/v1/operations/conversations/{conversation_id}/replay",
            json={"message_id": user_message["id"]},
        ).json()
        assert len(replayed["messages"]) == 4
        assert len(provider.calls) == 2
        assert "会话背景" in provider.calls[1]
    finally:
        clear_overrides()


def test_conversation_is_private_to_its_user(tmp_path: Path) -> None:
    client, _ = client_for(tmp_path, "student001", "Student@2026")
    try:
        conversation_id = client.post(
            "/api/v1/operations/conversations", json={"title": "私有会话"}
        ).json()["id"]
        other_login = client.post(
            "/api/v1/auth/login", json={"username": "teacher001", "password": "Teacher@2026"}
        ).json()
        client.headers.update({"Authorization": f"Bearer {other_login['access_token']}"})
        assert client.get(f"/api/v1/operations/conversations/{conversation_id}").status_code == 404
    finally:
        clear_overrides()
