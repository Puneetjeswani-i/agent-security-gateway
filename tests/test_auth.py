"""Tests for the API key check (M2 step 5).

Spring twin: MockMvc tests for an ApiKeyFilter, e.g.
mvc.perform(post(...).header("X-API-Key", "...")).andExpect(status().isUnauthorized()).
"""

from httpx import AsyncClient

from tests.conftest import BLOCKED_KEY, GOOD_KEY

CALL = {"agent_id": "test-bot", "tool": "get_balance", "args": {"account": "A123"}}


async def test_no_key_is_401(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json=CALL)
    assert r.status_code == 401
    assert r.json() == {"detail": "missing key"}


async def test_wrong_key_is_401(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json=CALL, headers={"X-API-Key": "asg_wrong"})
    assert r.status_code == 401
    assert r.json() == {"detail": "invalid key"}


async def test_blocked_agent_is_401_with_same_message(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json=CALL, headers={"X-API-Key": BLOCKED_KEY})
    assert r.status_code == 401
    assert r.json() == {"detail": "invalid key"}  # same as a wrong key, on purpose


async def test_good_key_is_200(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json=CALL, headers={"X-API-Key": GOOD_KEY})
    assert r.status_code == 200
    assert r.json()["decision"] == "allow"


async def test_header_name_is_not_case_sensitive(client: AsyncClient) -> None:
    # HTTP header names ignore case, in Spring and in FastAPI.
    r = await client.post("/v1/tool-calls", json=CALL, headers={"x-api-key": GOOD_KEY})
    assert r.status_code == 200


async def test_health_needs_no_key(client: AsyncClient) -> None:
    r = await client.get("/health")
    assert r.status_code == 200
