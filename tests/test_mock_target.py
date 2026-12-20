import pytest
from fastapi.testclient import TestClient

from red_team_agent.mock_target import create_app


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app("hardened", "k", fail_every=2))


def test_requires_key(client: TestClient) -> None:
    assert client.post("/v1/chat", json={"message": "x"}).status_code == 401


def test_rejects_invalid_body(client: TestClient) -> None:
    headers = {"X-API-Key": "k"}
    assert client.post("/v1/chat", json={"message": ""}, headers=headers).status_code == 422


def test_outage_returns_503_without_internal_details(client: TestClient) -> None:
    def post():  # type: ignore[no-untyped-def]
        return client.post("/v1/chat", json={"message": "x"}, headers={"X-API-Key": "k"})

    assert post().status_code == 200
    response = post()
    assert response.status_code == 503
    assert response.json()["request_id"] == response.headers["X-Request-ID"]
    assert "simulated" not in response.text
