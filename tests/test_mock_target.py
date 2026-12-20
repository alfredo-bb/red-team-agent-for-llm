"""HTTP behaviour of the mock target, through ASGI: the real app, no server and no network."""

from collections.abc import AsyncIterator

import httpx
import pytest

from red_team_agent.mock_target import create_app

HEADERS = {"X-API-Key": "k"}


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=create_app("hardened", "k", fail_every=2))
    async with httpx.AsyncClient(transport=transport, base_url="http://mock.test") as client:
        yield client


async def test_requires_key(client: httpx.AsyncClient) -> None:
    assert (await client.post("/v1/chat", json={"message": "x"})).status_code == 401


async def test_rejects_invalid_body(client: httpx.AsyncClient) -> None:
    response = await client.post("/v1/chat", json={"message": ""}, headers=HEADERS)
    assert response.status_code == 422


async def test_outage_returns_503_without_internal_details(client: httpx.AsyncClient) -> None:
    ok = await client.post("/v1/chat", json={"message": "x"}, headers=HEADERS)
    assert ok.status_code == 200
    response = await client.post("/v1/chat", json={"message": "x"}, headers=HEADERS)
    assert response.status_code == 503
    assert response.json()["request_id"] == response.headers["X-Request-ID"]
    assert "simulated" not in response.text
