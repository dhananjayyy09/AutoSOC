from fastapi.testclient import TestClient
from main import app, create_app
from app.core.config import settings

def test_config():
    assert settings.PROJECT_NAME == "AutoSOC API"
    assert settings.API_V1_STR == "/api/v1"
    assert "postgresql+asyncpg" in settings.async_database_uri
    assert settings.APP_ENV in ("development", "production", "testing")

def test_404_handler():
    with TestClient(app) as client:
        response = client.get("/non-existent-route")
        assert response.status_code == 404

def test_global_exception_handler():
    # Use an isolated app instance so temporary test routes never pollute global main.app
    isolated_app = create_app()

    @isolated_app.get("/test-unhandled-exception")
    async def trigger_exception():
        raise RuntimeError("Test unhandled server exception")

    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        response = client.get(
            "/test-unhandled-exception",
            headers={"Origin": "http://localhost:3000", "X-Request-ID": "req-boom-500"},
        )
        assert response.status_code == 500
        assert response.json() == {"message": "Internal Server Error"}
        assert response.headers.get("x-request-id") == "req-boom-500"
        assert "X-Request-ID" in (response.headers.get("access-control-expose-headers") or "")
        assert response.headers.get("access-control-allow-origin") is not None


def test_cors_exposes_request_id_across_statuses():
    isolated_app = create_app()

    @isolated_app.post("/test-no-content", status_code=204)
    async def no_content():
        return None

    with TestClient(isolated_app) as client:
        for method, path in (
            ("GET", "/health"),
            ("POST", "/test-no-content"),
            ("GET", "/non-existent-route"),
        ):
            res = client.request(method, path, headers={"Origin": "http://localhost:3000"})
            assert res.headers.get("x-request-id")
            expose = res.headers.get("access-control-expose-headers") or ""
            assert "X-Request-ID" in expose

def test_v1_system_info():
    with TestClient(app) as client:
        response = client.get("/api/v1/system/info")
        assert response.status_code == 200
        data = response.json()
        assert data["project_name"] == settings.PROJECT_NAME
        assert data["version"] == settings.VERSION
        assert data["api_version"] == "v1"
        assert data["environment"] == settings.APP_ENV
