"""Tests for the speed limit and the daily money limit (M6 part 2).

fakeredis is an in-memory Redis that runs the same Lua scripts (through lupa), so these
tests need no Redis server. Spring twin: an embedded Redis plus jqwik property tests.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import httpx2
import pytest
from httpx import AsyncClient
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from asg.demo import bank
from asg.entities import ToolCallTrace
from asg.limits import (
    BUCKET_TTL_SECONDS,
    SPEND_TTL_SECONDS,
    Limiter,
    TokenBucket,
    bucket_key,
    get_limiter,
    india_today,
    to_paise,
)
from asg.main import app
from asg.models import Decision
from asg.policy import PolicyFile, Rule, get_policy
from asg.proxy import ToolRouter, get_tool_router
from tests.conftest import GOOD_KEY, fake_limiter

LIMIT = 10_000_00  # Rs 10,000 in paise, the default daily limit
NOON = 1_800_000_000.0  # any fixed "now" for the fake clock, in seconds


# ---------- step 1: the token bucket in plain Python ----------


def test_bucket_allows_a_burst_of_five_then_refuses() -> None:
    b = TokenBucket(capacity=5, refill_per_second=0.5, now=NOON)
    assert [b.allow(NOON) for _ in range(6)] == [True] * 5 + [False]


def test_bucket_gives_one_token_back_every_two_seconds() -> None:
    b = TokenBucket(capacity=5, refill_per_second=0.5, now=NOON)
    for _ in range(5):
        b.allow(NOON)
    assert not b.allow(NOON + 1.9)  # 0.95 of a token: not yet
    assert b.allow(NOON + 2.0)  # a whole token
    assert not b.allow(NOON + 2.0)


def test_bucket_never_holds_more_than_its_capacity() -> None:
    b = TokenBucket(capacity=5, refill_per_second=0.5, now=NOON)
    # An hour of rest still gives only 5 calls in a row, not 1,800.
    assert sum(b.allow(NOON + 3600) for _ in range(10)) == 5


def test_bucket_ignores_a_clock_that_goes_back() -> None:
    b = TokenBucket(capacity=1, refill_per_second=0.5, now=NOON)
    assert b.allow(NOON)
    assert not b.allow(NOON - 100)  # going back in time must not add tokens


# Property (b): whatever the gaps between calls, allowed <= capacity + rate * elapsed.
GAPS = st.lists(st.floats(min_value=0, max_value=3, allow_nan=False), max_size=60)
# Floats add up with tiny errors; a millionth of a call is the slack we allow for that.
SLACK = 1e-6


@given(gaps=GAPS)
def test_python_bucket_never_beats_the_refill_rate(gaps: list[float]) -> None:
    b = TokenBucket(capacity=5, refill_per_second=0.5, now=NOON)
    now, allowed = NOON, 0
    for gap in gaps:
        now += gap
        allowed += b.allow(now)
    assert allowed <= 5 + 0.5 * (now - NOON) + SLACK


@settings(max_examples=50, deadline=None)  # each example runs Lua: keep it quick
@given(gaps=GAPS)
def test_redis_bucket_never_beats_the_refill_rate(gaps: list[float]) -> None:
    async def run() -> tuple[int, float]:
        limiter = fake_limiter()  # the defaults: 5 tokens, 0.5 a second
        now, allowed = NOON, 0
        first = await limiter.allow_call("bot", "get_balance", now)  # starts the clock
        allowed += first.allowed
        for gap in gaps:
            now += gap
            allowed += (await limiter.allow_call("bot", "get_balance", now)).allowed
        return allowed, now - NOON

    allowed, elapsed = asyncio.run(run())
    assert allowed <= 5 + 0.5 * elapsed + SLACK


# ---------- step 2: the bucket in Redis ----------


async def test_redis_bucket_matches_the_python_one() -> None:
    limiter = fake_limiter()
    results = [await limiter.allow_call("bot", "get_balance", NOON) for _ in range(6)]
    assert [r.allowed for r in results] == [True] * 5 + [False]
    assert results[-1].retry_after_ms == 2000  # one whole token takes 2 s
    assert results[-1].retry_after_seconds == 2
    assert (await limiter.allow_call("bot", "get_balance", NOON + 2)).allowed


async def test_each_agent_and_tool_has_its_own_bucket() -> None:
    limiter = fake_limiter()
    for _ in range(5):
        await limiter.allow_call("bot", "get_balance", NOON)
    assert not (await limiter.allow_call("bot", "get_balance", NOON)).allowed
    assert (await limiter.allow_call("bot", "read_inbox", NOON)).allowed  # other tool
    assert (await limiter.allow_call("other-bot", "get_balance", NOON)).allowed  # other agent


async def test_bucket_key_expires_so_redis_forgets_idle_agents() -> None:
    limiter = fake_limiter()
    await limiter.allow_call("bot", "get_balance", NOON)
    ttl = await limiter.redis.ttl(bucket_key("bot", "get_balance"))
    assert 0 < ttl <= BUCKET_TTL_SECONDS


# ---------- step 3: the daily money limit ----------


@pytest.mark.parametrize(
    ("rupees", "paise"),
    [(1200, 120000), (1200.5, 120050), ("1200", 120000), (0.1, 10), (0.001, 1), (10000, LIMIT)],
)
def test_to_paise_counts_exactly(rupees: Any, paise: int) -> None:
    assert to_paise(rupees) == paise


@pytest.mark.parametrize("bad", [0, -5, None, True, "lots", float("nan"), float("inf"), [1]])
def test_to_paise_refuses_what_is_not_an_amount(bad: Any) -> None:
    assert to_paise(bad) is None


def test_india_today_turns_at_midnight_india_time() -> None:
    # 18:29 UTC is 23:59 in India; 18:31 UTC is 00:01 the next day.
    assert india_today(datetime(2026, 12, 25, 18, 29, tzinfo=UTC)).isoformat() == "2026-12-25"
    assert india_today(datetime(2026, 12, 25, 18, 31, tzinfo=UTC)).isoformat() == "2026-12-26"


async def test_reserve_up_to_the_limit_then_refuse() -> None:
    limiter = fake_limiter()
    assert await limiter.reserve("bot", 6_000_00) is not None
    assert await limiter.reserve("bot", 4_000_00) is not None  # exactly Rs 10,000: fine
    assert await limiter.reserve("bot", 1) is None  # one paisa more: no
    assert await limiter.spent_today("bot") == LIMIT  # the refused one changed nothing


async def test_refund_gives_the_money_back() -> None:
    limiter = fake_limiter()
    taken = await limiter.reserve("bot", 9_000_00)
    assert taken is not None
    await limiter.refund(taken)
    assert await limiter.spent_today("bot") == 0
    assert await limiter.reserve("bot", 9_000_00) is not None


async def test_a_new_day_starts_from_zero() -> None:
    limiter = fake_limiter()
    late = datetime(2026, 12, 25, 18, 29, tzinfo=UTC)  # 23:59 in India
    after_midnight = datetime(2026, 12, 25, 18, 31, tzinfo=UTC)  # 00:01 in India
    assert await limiter.reserve("bot", LIMIT, now=late) is not None
    assert await limiter.reserve("bot", 1, now=late) is None
    assert await limiter.reserve("bot", LIMIT, now=after_midnight) is not None


async def test_spend_key_expires_after_two_days() -> None:
    limiter = fake_limiter()
    taken = await limiter.reserve("bot", 100)
    assert taken is not None
    assert 0 < await limiter.redis.ttl(taken.key) <= SPEND_TTL_SECONDS


async def test_each_agent_has_its_own_daily_total() -> None:
    limiter = fake_limiter()
    assert await limiter.reserve("bot", LIMIT) is not None
    assert await limiter.reserve("other-bot", LIMIT) is not None


# Property (a): whatever transfers are asked for, the day's total never passes the limit,
# and a transfer is refused only when it really would have passed it.
@settings(max_examples=50, deadline=None)
@given(amounts=st.lists(st.integers(min_value=1, max_value=600_000), max_size=40))
def test_daily_total_never_passes_the_limit(amounts: list[int]) -> None:
    async def run() -> tuple[int, int]:
        limiter = fake_limiter()
        total = 0
        for paise in amounts:
            taken = await limiter.reserve("bot", paise)
            if taken is None:
                assert total + paise > LIMIT  # refused only when it would go over
            else:
                total += paise
            assert total <= LIMIT
        return total, await limiter.spent_today("bot")

    allowed_total, in_redis = asyncio.run(run())
    assert allowed_total == in_redis <= LIMIT


@settings(max_examples=30, deadline=None)
@given(amounts=st.lists(st.integers(min_value=1, max_value=600_000), min_size=1, max_size=20))
def test_daily_limit_holds_when_calls_race(amounts: list[int]) -> None:
    """All transfers at the same moment (asyncio.gather): the Lua script still lets
    through at most the limit, because Redis runs each script whole."""

    async def run() -> int:
        limiter = fake_limiter()
        await asyncio.gather(*(limiter.reserve("bot", p) for p in amounts))
        return await limiter.spent_today("bot")

    assert asyncio.run(run()) <= LIMIT


# ---------- the gates in the proxy ----------

FAKE_TOOLS = {"bank": ["get_balance", "transfer_money"], "mail": ["read_inbox", "send_email"]}
UPSTREAM = {name: f"http://{name}/mcp" for name in FAKE_TOOLS}
KEY = {"X-API-Key": GOOD_KEY}
RAN: list[dict[str, Any]] = []  # every call the fake servers really ran
BANK_SAYS_NO = {"value": False}  # flip to make transfer_money fail like "not enough money"


def fake_server(request: httpx.Request) -> httpx.Response:
    server = request.url.host
    body = json.loads(request.content)
    rpc_id = body.get("id")
    if body["method"] == "tools/list":
        tools = [{"name": n, "inputSchema": {"type": "object"}} for n in FAKE_TOOLS[server]]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools}}
        )
    RAN.append(body["params"])
    failed = body["params"]["name"] == "transfer_money" and BANK_SAYS_NO["value"]
    result = {"content": [{"type": "text", "text": "done"}], "isError": failed}
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc_id, "result": result})


def no_approval_rules(policy: PolicyFile) -> PolicyFile:
    """The repo's rules, but any amount to EB-555 is simply allowed.

    Since M7 a transfer over Rs 2,000 waits for a person. These tests are about the
    limits, not about approval, so they use rules where Rs 4,000 bills just go through.
    Unknown accounts are still denied.
    """
    rules = [r for r in policy.rules if r.tool != "transfer_money"]
    rules += [
        Rule(tool="transfer_money", when={"to_account_in": ["EB-555"]}, decision=Decision.ALLOW),
        Rule(tool="transfer_money", when={"to_account_not_in": ["EB-555"]}, decision=Decision.DENY),
    ]
    return PolicyFile(default=policy.default, rules=rules)


@pytest.fixture
async def real_limits(client: AsyncClient, policy: PolicyFile) -> AsyncIterator[Limiter]:
    """The default limits (5 calls, 0.5 a second, Rs 10,000 a day) and the fake servers."""
    RAN.clear()
    BANK_SAYS_NO["value"] = False
    limiter = fake_limiter()
    router = ToolRouter(UPSTREAM, httpx.AsyncClient(transport=httpx.MockTransport(fake_server)))
    loose = no_approval_rules(policy)
    app.dependency_overrides[get_policy] = lambda: loose
    app.dependency_overrides[get_limiter] = lambda: limiter
    app.dependency_overrides[get_tool_router] = lambda: router
    yield limiter
    await router.http.aclose()


def call(tool: str, **args: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def bill(rupees: float) -> dict[str, Any]:
    return call("transfer_money", from_account="A123", to_account="EB-555", amount=rupees)


async def latest_trace(maker: async_sessionmaker[AsyncSession]) -> ToolCallTrace:
    async with maker() as session:
        trace = await session.scalar(select(ToolCallTrace).order_by(ToolCallTrace.id.desc()))
    assert trace is not None
    return trace


@pytest.mark.usefixtures("real_limits")
async def test_sixth_quick_call_gets_429_and_a_trace(
    client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    for _ in range(5):
        r = await client.post("/mcp", json=call("get_balance", account="A123"), headers=KEY)
        assert r.status_code == 200
    r = await client.post("/mcp", json=call("get_balance", account="A123"), headers=KEY)
    assert r.status_code == 429
    assert r.headers["Retry-After"] in {"1", "2"}  # about 2 s, minus the time the test took
    assert r.json()["error"]["message"].startswith("Too many calls to get_balance")
    assert len(RAN) == 5  # the sixth never reached the bank

    trace = await latest_trace(sessionmaker)
    assert (trace.tool, trace.decision, trace.reason, trace.ok) == (
        "get_balance",
        "deny",
        "rate_limited",
        False,
    )


@pytest.mark.usefixtures("real_limits")
async def test_speed_limit_runs_before_the_rules(
    client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    theft = call("transfer_money", from_account="A123", to_account="ATK-999", amount=100)
    codes = [(await client.post("/mcp", json=theft, headers=KEY)).status_code for _ in range(6)]
    assert codes == [403] * 5 + [429]  # the rules said no 5 times; then the bucket was empty
    assert (await latest_trace(sessionmaker)).reason == "rate_limited"
    assert RAN == []


@pytest.mark.usefixtures("real_limits")
async def test_policy_refusals_now_say_why(
    client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    theft = call("transfer_money", from_account="A123", to_account="ATK-999", amount=100)
    assert (await client.post("/mcp", json=theft, headers=KEY)).status_code == 403
    assert (await latest_trace(sessionmaker)).reason == "policy"


async def test_transfers_stop_at_the_daily_limit(
    client: AsyncClient,
    real_limits: Limiter,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    # Each Rs 4,000 bill passes the rules (EB-555; see no_approval_rules). Two fit in Rs 10,000.
    assert (await client.post("/mcp", json=bill(4000), headers=KEY)).status_code == 200
    assert (await client.post("/mcp", json=bill(4000), headers=KEY)).status_code == 200
    r = await client.post("/mcp", json=bill(4000), headers=KEY)
    assert r.status_code == 403
    assert r.json()["error"]["message"].startswith("Daily money limit")
    assert len(RAN) == 2  # the bank saw only the first two
    assert await real_limits.spent_today("test-bot") == 8_000_00

    trace = await latest_trace(sessionmaker)
    assert (trace.decision, trace.reason) == ("deny", "daily_limit")

    # Rs 2,000 still fits under Rs 10,000.
    assert (await client.post("/mcp", json=bill(2000), headers=KEY)).status_code == 200
    assert await real_limits.spent_today("test-bot") == LIMIT


async def test_failed_bank_call_gives_the_money_back(
    client: AsyncClient,
    real_limits: Limiter,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    BANK_SAYS_NO["value"] = True
    r = await client.post("/mcp", json=bill(4000), headers=KEY)
    assert r.status_code == 200
    assert r.json()["result"]["isError"]  # the agent sees the bank's own "no"
    assert await real_limits.spent_today("test-bot") == 0  # nothing counted

    trace = await latest_trace(sessionmaker)
    assert (trace.decision, trace.ok, trace.reason) == ("allow", False, None)


async def test_bank_that_never_answers_keeps_the_money_counted(
    client: AsyncClient, real_limits: Limiter
) -> None:
    """A timeout does not say the money did NOT move, so it stays counted (fail safe)."""

    def broken(request: httpx.Request) -> httpx.Response:
        if json.loads(request.content)["method"] == "tools/list":
            return fake_server(request)
        raise httpx.ReadTimeout("no answer", request=request)

    router = ToolRouter(UPSTREAM, httpx.AsyncClient(transport=httpx.MockTransport(broken)))
    app.dependency_overrides[get_tool_router] = lambda: router
    r = await client.post("/mcp", json=bill(4000), headers=KEY)
    await router.http.aclose()
    assert r.status_code == 502
    assert await real_limits.spent_today("test-bot") == 4_000_00


@pytest.mark.usefixtures("real_limits")
async def test_transfer_without_a_countable_amount_is_refused(client: AsyncClient) -> None:
    # A rules file that allows every transfer, to show the limit still guards the money.
    open_rules = PolicyFile.model_validate(
        {"default": "deny", "rules": [{"tool": "transfer_money", "decision": "allow"}]}
    )
    app.dependency_overrides[get_policy] = lambda: open_rules
    nonsense = call("transfer_money", from_account="A123", to_account="EB-555", amount="lots")
    r = await client.post("/mcp", json=nonsense, headers=KEY)
    assert r.status_code == 403
    big = call("transfer_money", from_account="A123", to_account="EB-555", amount=10_000.01)
    assert (await client.post("/mcp", json=big, headers=KEY)).status_code == 403
    assert RAN == []


@pytest.mark.usefixtures("real_limits")
async def test_redis_down_means_no_calls_at_all(
    client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # Port 1 has no Redis: every check fails, and the gateway must refuse, not wave through.
    down = Limiter(Redis.from_url("redis://127.0.0.1:1/0", socket_connect_timeout=0.5))
    app.dependency_overrides[get_limiter] = lambda: down
    r = await client.post("/mcp", json=call("get_balance", account="A123"), headers=KEY)
    await down.aclose()
    assert r.status_code == 503
    assert RAN == []
    assert (await latest_trace(sessionmaker)).reason == "limits_unavailable"


# ---------- end to end: a real MCP client through the gateway to the real bank ----------


def agent_client() -> Client:
    http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), headers=KEY, timeout=10.0)
    return Client(streamable_http_client("http://gateway/mcp", http_client=http))


@pytest.mark.usefixtures("gateway")
async def test_real_client_hits_the_daily_limit_and_the_bank_keeps_its_money(
    policy: PolicyFile,
) -> None:
    limiter = fake_limiter()  # the real Rs 10,000 limit
    loose = no_approval_rules(policy)
    app.dependency_overrides[get_policy] = lambda: loose
    app.dependency_overrides[get_limiter] = lambda: limiter
    pay = {"from_account": "A123", "to_account": "EB-555", "amount": 4000.0}
    async with agent_client() as c:
        assert not (await c.call_tool("transfer_money", pay)).is_error
        assert not (await c.call_tool("transfer_money", pay)).is_error
        with pytest.raises(MCPError, match="Daily money limit"):
            await c.call_tool("transfer_money", pay)
    assert len(bank.TRANSFERS) == 2
    assert bank.BALANCES["A123"] == 92_000.0


@pytest.mark.usefixtures("gateway")
async def test_real_client_is_told_to_slow_down() -> None:
    limiter = fake_limiter()  # 5 calls, then 1 every 2 s
    app.dependency_overrides[get_limiter] = lambda: limiter
    async with agent_client() as c:
        for _ in range(5):
            await c.call_tool("get_balance", {"account": "A123"})
        with pytest.raises(MCPError, match="Too many calls"):
            await c.call_tool("get_balance", {"account": "A123"})
