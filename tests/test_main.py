"""Tests for the endpoints.

Spring twin: @WebMvcTest with MockMvc. `client` (from conftest.py) is a pretend
caller, so no real server or network is needed. Run with: uv run pytest
"""

from httpx import AsyncClient

from asg.config import Settings, get_settings
from asg.main import app
from tests.conftest import GOOD_KEY

KEY = {"X-API-Key": GOOD_KEY}


async def test_health_is_ok(client: AsyncClient) -> None:
    r = await client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


async def test_allows_tool_call(client: AsyncClient) -> None:
    r = await client.post(
        "/v1/tool-calls",
        json={"agent_id": "bank-bot", "tool": "transfer", "args": {}},
        headers=KEY,
    )
    assert r.status_code == 200  # like .andExpect(status().isOk())
    assert r.json()["decision"] == "allow"  # like jsonPath("$.decision").value("allow")
    assert r.json()["reason"] == "no rules yet"


async def test_args_are_optional(client: AsyncClient) -> None:
    r = await client.post(
        "/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"}, headers=KEY
    )
    assert r.status_code == 200


async def test_rejects_missing_tool(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json={"agent_id": "bank-bot"}, headers=KEY)
    assert r.status_code == 422  # Spring would say 400; FastAPI says 422


async def test_settings_can_be_swapped_for_a_fake(client: AsyncClient) -> None:
    # Like @MockBean / @TestConfiguration: give the endpoint a fake Settings.
    called: list[str] = []

    def fake_settings() -> Settings:
        called.append("fake")
        return Settings(env="test")

    app.dependency_overrides[get_settings] = fake_settings
    r = await client.post(
        "/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"}, headers=KEY
    )
    del app.dependency_overrides[get_settings]  # the client fixture clears the rest
    assert r.status_code == 200
    assert called == ["fake"]  # the fake was used, not the real one
