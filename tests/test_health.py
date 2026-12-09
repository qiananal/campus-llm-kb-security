from app.main import app
from fastapi.testclient import TestClient


def test_health() -> None:
    response = TestClient(app).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dependency_health_reports_all_security_engines() -> None:
    response = TestClient(app).get("/api/v1/health/dependencies")
    body = response.json()
    assert response.status_code == 200
    assert body["status"] in {"healthy", "degraded"}
    assert body["summary"]["total"] == 6
    names = {component["name"] for component in body["components"]}
    assert names == {"api", "presidio", "yara", "clamav", "llm_guard", "audit"}
    api = next(item for item in body["components"] if item["name"] == "api")
    assert api["status"] == "healthy"
