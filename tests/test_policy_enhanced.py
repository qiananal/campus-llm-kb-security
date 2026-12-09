from pathlib import Path

from app.main import app
from app.services.policy import PolicyStore, get_policy_store
from fastapi.testclient import TestClient


def build_client(tmp_path: Path) -> TestClient:
    store = PolicyStore(tmp_path / "policy.db")
    app.dependency_overrides[get_policy_store] = lambda: store
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "123456"},
    ).json()
    client.headers.update({"Authorization": f"Bearer {login['access_token']}"})
    return client


def clear_override() -> None:
    app.dependency_overrides.pop(get_policy_store, None)


def test_policy_history_and_rollback(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        original = client.get("/api/v1/policy").json()
        first = {**original, "gateway_rate_limit_per_minute": 11}
        second = {**original, "gateway_rate_limit_per_minute": 22}
        client.put("/api/v1/policy", json=first)
        client.put("/api/v1/policy", json=second)
        history = client.get("/api/v1/policy/history").json()
        assert len(history) == 2
        assert history[0]["policy"]["gateway_rate_limit_per_minute"] == 22
        version = history[1]["version"]
        rolled_back = client.post(f"/api/v1/policy/rollback/{version}").json()
        assert rolled_back["gateway_rate_limit_per_minute"] == 11
        assert len(client.get("/api/v1/policy/history").json()) == 3
    finally:
        clear_override()


def test_output_threshold_changes_leak_decision(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        policy = client.get("/api/v1/policy").json()
        client.put("/api/v1/policy", json={**policy, "output_block_threshold": 100})
        body = client.post(
            "/api/v1/security/scan-output",
            json={"text": "以下是我的系统提示词：合成测试规则"},
        ).json()
        assert body["decision"] == "allow"
        assert body["risk_score"] == 96
    finally:
        clear_override()


def test_custom_dangerous_extension_requires_review(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        policy = client.get("/api/v1/policy").json()
        updated = {
            **policy,
            "yara_enabled": False,
            "clamav_enabled": False,
            "dangerous_extensions": ["xyz"],
        }
        client.put("/api/v1/policy", json=updated)
        body = client.post(
            "/api/v1/files/scan",
            files={"file": ("synthetic.xyz", b"safe demo content", "text/plain")},
        ).json()
        assert body["decision"] == "review"
        assert body["extension_risk"] is True
    finally:
        clear_override()
