from pathlib import Path

from app.main import app
from app.services.auth import AuthStore, get_auth_store
from fastapi.testclient import TestClient


def build_client(tmp_path: Path) -> TestClient:
    store = AuthStore(tmp_path / "auth.db")
    app.dependency_overrides[get_auth_store] = lambda: store
    return TestClient(app)


def clear_override() -> None:
    app.dependency_overrides.pop(get_auth_store, None)


def login(client: TestClient, username: str, password: str):
    return client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )


def test_login_me_and_logout_revokes_session(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        response = login(client, "student001", "Student@2026")
        assert response.status_code == 200
        token = response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        me = client.get("/api/v1/auth/me", headers=headers)
        assert me.json()["role"] == "student"
        assert me.json()["subject_id"] == "20260001"
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 204
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    finally:
        clear_override()


def test_tampered_token_is_rejected(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        token = login(client, "student001", "Student@2026").json()["access_token"]
        tampered = f"{token[:-1]}{'A' if token[-1] != 'A' else 'B'}"
        response = client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered}"}
        )
        assert response.status_code == 401
    finally:
        clear_override()


def test_five_failed_logins_temporarily_lock_account(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        for _ in range(5):
            assert login(client, "student001", "WrongPassword!").status_code == 401
        locked = login(client, "student001", "Student@2026")
        assert locked.status_code == 401
        assert "五分钟" in locked.json()["detail"]
    finally:
        clear_override()


def test_student_cannot_access_security_admin_api(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        token = login(client, "student001", "Student@2026").json()["access_token"]
        response = client.get(
            "/api/v1/alerts", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 403
    finally:
        clear_override()


def test_admin_can_access_security_admin_api(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    try:
        token = login(client, "admin", "123456").json()["access_token"]
        response = client.get(
            "/api/v1/alerts", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200
    finally:
        clear_override()
