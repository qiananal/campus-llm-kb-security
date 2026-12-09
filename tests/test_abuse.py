from pathlib import Path

import pytest
from app.main import app
from app.services.abuse import (
    AbuseProtectionStore,
    RateLimitExceeded,
    get_abuse_protection_store,
)
from fastapi.testclient import TestClient


def test_rate_limit_returns_retry_window(tmp_path: Path) -> None:
    store = AbuseProtectionStore(tmp_path / "abuse.db")
    store.check_rate("user:one", "gateway", 2, 60)
    store.check_rate("user:one", "gateway", 2, 60)
    with pytest.raises(RateLimitExceeded) as captured:
        store.check_rate("user:one", "gateway", 2, 60)
    assert captured.value.retry_after == 60


def test_repeated_violations_auto_block_and_admin_can_unblock(tmp_path: Path) -> None:
    store = AbuseProtectionStore(tmp_path / "abuse.db")
    for _ in range(3):
        store.record_violation(
            "user:attacker",
            threshold=3,
            block_minutes=15,
            reason="synthetic repeated attack",
        )
    with pytest.raises(RateLimitExceeded):
        store.check_rate("user:attacker", "gateway", 20, 60)
    app.dependency_overrides[get_abuse_protection_store] = lambda: store
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "123456"},
    ).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    try:
        blocks = client.get("/api/v1/abuse/blocks", headers=headers).json()
        assert blocks[0]["identifier"] == "user:attacker"
        response = client.delete("/api/v1/abuse/blocks/user:attacker", headers=headers)
        assert response.status_code == 204
        store.check_rate("user:attacker", "gateway", 20, 60)
    finally:
        app.dependency_overrides.pop(get_abuse_protection_store, None)
