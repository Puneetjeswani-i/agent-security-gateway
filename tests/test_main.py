"""Tests for the endpoints.

Spring twin: @WebMvcTest with MockMvc. `client` (from conftest.py) is a pretend
caller, so no real server or network is needed. Run with: uv run pytest
"""

from httpx import AsyncClient

from asg.main import app
from asg.models import Decision
from asg.policy import PolicyFile, Rule, get_policy
from tests.conftest import GOOD_KEY

KEY = {"X-API-Key": GOOD_KEY}


async def test_health_is_ok(client: AsyncClient) -> None:
    r = await client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


async def test_allows_a_safe_tool_call(client: AsyncClient) -> None:
    r = await client.post(
        "/v1/tool-calls",
        json={"agent_id": "bank-bot", "tool": "get_balance", "args": {"account": "A123"}},
        headers=KEY,
    )
    assert r.status_code == 200  # like .andExpect(status().isOk())
    assert r.json()["decision"] == "allow"  # like jsonPath("$.decision").value("allow")
    assert r.json()["reason"] == "allowed by policy"


async def test_policy_answers_deny_and_needs_approval(client: AsyncClient) -> None:
    # M6: the same rules as the proxy. This endpoint only answers; nothing runs.
    theft = {"from_account": "A123", "to_account": "ATK-999", "amount": 50000}
    big_bill = {"from_account": "A123", "to_account": "EB-555", "amount": 9000}
    for args, expected in [(theft, "deny"), (big_bill, "needs_approval")]:
        r = await client.post(
            "/v1/tool-calls",
            json={"agent_id": "bank-bot", "tool": "transfer_money", "args": args},
            headers=KEY,
        )
        assert r.status_code == 200  # the check itself worked; the ANSWER is no
        assert r.json()["decision"] == expected


async def test_args_are_optional(client: AsyncClient) -> None:
    r = await client.post(
        "/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"}, headers=KEY
    )
    assert r.status_code == 200


async def test_rejects_missing_tool(client: AsyncClient) -> None:
    r = await client.post("/v1/tool-calls", json={"agent_id": "bank-bot"}, headers=KEY)
    assert r.status_code == 422  # Spring would say 400; FastAPI says 422


async def test_policy_can_be_swapped_for_a_fake(client: AsyncClient) -> None:
    # Like @MockBean / @TestConfiguration: give the endpoint a fake rule book.
    called: list[str] = []

    def fake_policy() -> PolicyFile:
        called.append("fake")
        return PolicyFile(rules=[Rule(tool="transfer", decision=Decision.ALLOW)])

    app.dependency_overrides[get_policy] = fake_policy
    r = await client.post(
        "/v1/tool-calls", json={"agent_id": "bank-bot", "tool": "transfer"}, headers=KEY
    )
    assert r.status_code == 200
    assert r.json()["decision"] == "allow"  # the real policies.yaml has no "transfer" tool
    assert called == ["fake"]  # the fake was used, not the real one
