"""Tests for human approval (M7): parking, the approve/deny buttons, the timeout and
the live feed.

The bank, mail and web servers here are fakes (httpx.MockTransport), like WireMock.
A parked call is a request that does not answer until someone presses a button, so
the tests send it as a background task (asyncio.create_task, like
CompletableFuture.supplyAsync in Java), press the button, then read its answer.
"""

import asyncio
import json
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from asg.approvals import ApprovalBox, ApprovalStatus
from asg.config import Settings, get_settings
from asg.entities import Agent, Approval, Base, ToolCallTrace
from asg.keys import hash_key
from asg.limits import get_limiter
from asg.main import app
from asg.proxy import ToolRouter, get_tool_router
from tests.conftest import GOOD_KEY, fake_limiter

KEY = {"X-API-Key": GOOD_KEY}
ADMIN_KEY = "admin_test789"
ADMIN = {"X-Admin-Key": ADMIN_KEY}

FAKE_TOOLS = {"bank": ["get_balance", "transfer_money"], "mail": ["read_inbox", "send_email"]}
UPSTREAM = {name: f"http://{name}/mcp" for name in FAKE_TOOLS}
RAN: list[dict[str, Any]] = []  # every call the fake bank really ran


def fake_server(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    rpc_id = body.get("id")
    if body["method"] == "tools/list":
        tools = [
            {"name": n, "inputSchema": {"type": "object"}} for n in FAKE_TOOLS[request.url.host]
        ]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools}}
        )
    RAN.append(body["params"])
    result = {"content": [{"type": "text", "text": "done"}], "isError": False}
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc_id, "result": result})


@pytest.fixture
async def sessionmaker(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Like the shared fixture, but a SQLite FILE with its own connection per session.

    The shared in-memory database has one connection for everybody. That is fine when
    requests take turns, but here a parked call and an admin's click run at the same
    time, and one session's clean-up could undo the other's unsaved work on the shared
    connection. Real Postgres gives each session its own connection, and so does this.
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm7.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as session:
        session.add(Agent(name="test-bot", api_key_hash=hash_key(GOOD_KEY)))
        await session.commit()
    yield maker
    await engine.dispose()


@pytest.fixture
async def servers(client: AsyncClient) -> AsyncIterator[ToolRouter]:
    """Fake servers plus an admin key. `client` comes first, so the DB is set up."""
    RAN.clear()
    router = ToolRouter(UPSTREAM, httpx.AsyncClient(transport=httpx.MockTransport(fake_server)))
    app.dependency_overrides[get_tool_router] = lambda: router
    app.dependency_overrides[get_settings] = lambda: Settings(admin_key=ADMIN_KEY)
    yield router
    await router.http.aclose()


def pay(rupees: float, to: str = "EB-555") -> dict[str, Any]:
    args = {"from_account": "A123", "to_account": to, "amount": rupees}
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "transfer_money", "arguments": args},
    }


async def next_ticket(box: ApprovalBox, seen: set[str] | None = None) -> str:
    """Wait until a call is parked and return its ticket id (one we have not seen yet)."""
    for _ in range(300):
        new = [i for i in box.pending if i not in (seen or set())]
        if new:
            return new[0]
        await asyncio.sleep(0.01)
    raise AssertionError("no call was parked")


def park(client: AsyncClient, rupees: float = 3000.0) -> asyncio.Task[httpx.Response]:
    """Send a big transfer in the background. It waits until someone answers."""
    return asyncio.create_task(client.post("/mcp", json=pay(rupees), headers=KEY))


async def ticket_row(maker: async_sessionmaker[AsyncSession], ticket: str) -> Approval:
    async with maker() as session:
        row = await session.get(Approval, ticket)
    assert row is not None
    return row


async def latest_trace(maker: async_sessionmaker[AsyncSession]) -> ToolCallTrace:
    async with maker() as session:
        trace = await session.scalar(select(ToolCallTrace).order_by(ToolCallTrace.id.desc()))
    assert trace is not None
    return trace


# ---------- step 1: who gets asked ----------


@pytest.mark.usefixtures("servers")
async def test_small_bill_goes_straight_through(
    client: AsyncClient, approval_box: ApprovalBox
) -> None:
    r = await client.post("/mcp", json=pay(1500), headers=KEY)  # at most Rs 2,000: allow
    assert r.status_code == 200
    assert len(RAN) == 1
    assert approval_box.pending == {}  # nobody was asked


@pytest.mark.usefixtures("servers")
async def test_attack_is_blocked_by_the_rules_without_asking_anyone(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # Over Rs 2,000 (needs_approval) AND an unknown account (deny): deny is stricter.
    r = await client.post("/mcp", json=pay(50000, to="ATK-999"), headers=KEY)
    assert r.status_code == 403
    assert r.json()["error"]["message"].startswith("Blocked by policy")
    assert approval_box.pending == {}
    async with sessionmaker() as session:
        assert await session.scalar(select(Approval)) is None  # no ticket at all
    assert RAN == []


# ---------- steps 2 and 3: parking, approve, deny ----------


@pytest.mark.usefixtures("servers")
async def test_approved_call_runs_on_the_bank(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    assert RAN == []  # parked: the bank has not seen it yet

    r = await client.post(f"/v1/approvals/{ticket}/approve", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["status"] == "approved"

    answer = await waiting
    assert answer.status_code == 200  # the agent's call went through
    assert RAN[0]["arguments"]["amount"] == 3000
    trace = await latest_trace(sessionmaker)
    assert (trace.decision, trace.reason, trace.ok) == ("allow", "approved_by_human", True)
    row = await ticket_row(sessionmaker, ticket)
    assert row.status == "approved"
    assert row.decided_at is not None


@pytest.mark.usefixtures("servers")
async def test_denied_call_never_reaches_the_bank(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    r = await client.post(f"/v1/approvals/{ticket}/deny", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["status"] == "denied"

    answer = await waiting
    assert answer.status_code == 403
    assert answer.json()["error"]["message"].startswith("Denied by a person")
    assert RAN == []
    trace = await latest_trace(sessionmaker)
    assert (trace.decision, trace.reason) == ("deny", "denied_by_human")


@pytest.mark.usefixtures("servers")
async def test_nobody_answers_means_no(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    approval_box.timeout_seconds = 0.2  # 0.2 s instead of 2 minutes
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    answer = await waiting

    assert answer.status_code == 403
    assert answer.json()["error"]["message"].startswith("Nobody approved it in time")
    assert RAN == []
    assert (await latest_trace(sessionmaker)).reason == "approval_timeout"
    assert (await ticket_row(sessionmaker, ticket)).status == "expired"
    assert approval_box.waiting == {}  # cleaned up


@pytest.mark.usefixtures("servers")
async def test_late_click_after_the_timeout_gets_409(
    client: AsyncClient, approval_box: ApprovalBox
) -> None:
    approval_box.timeout_seconds = 0.2
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    await waiting  # the time ran out
    r = await client.post(f"/v1/approvals/{ticket}/approve", headers=ADMIN)
    assert r.status_code == 409
    assert RAN == []


@pytest.mark.usefixtures("servers")
async def test_only_the_first_answer_counts(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    assert (await client.post(f"/v1/approvals/{ticket}/deny", headers=ADMIN)).status_code == 200
    second = await client.post(f"/v1/approvals/{ticket}/approve", headers=ADMIN)
    assert second.status_code == 409  # already decided
    assert (await waiting).status_code == 403  # the first answer (deny) stands
    assert (await ticket_row(sessionmaker, ticket)).status == "denied"
    assert RAN == []


@pytest.mark.usefixtures("servers")
async def test_two_admins_at_the_same_moment_only_one_wins(
    client: AsyncClient, approval_box: ApprovalBox
) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    answers = await asyncio.gather(
        client.post(f"/v1/approvals/{ticket}/approve", headers=ADMIN),
        client.post(f"/v1/approvals/{ticket}/deny", headers=ADMIN),
    )
    assert sorted(a.status_code for a in answers) == [200, 409]
    await waiting


@pytest.mark.usefixtures("servers")
async def test_unknown_ticket_is_404(client: AsyncClient) -> None:
    r = await client.post("/v1/approvals/no-such-ticket/approve", headers=ADMIN)
    assert r.status_code == 404


@pytest.mark.usefixtures("servers")
@pytest.mark.parametrize(
    "headers",
    [{}, {"X-Admin-Key": "wrong"}, KEY],  # no key, a wrong key, an AGENT's key
)
async def test_only_an_admin_can_answer(
    client: AsyncClient, approval_box: ApprovalBox, headers: dict[str, str]
) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    r = await client.post(f"/v1/approvals/{ticket}/approve", headers=headers)
    assert r.status_code == 403  # an agent can never approve its own transfer
    await client.post(f"/v1/approvals/{ticket}/deny", headers=ADMIN)  # end the wait
    await waiting
    assert RAN == []


@pytest.mark.usefixtures("servers")
async def test_nobody_can_answer_when_no_admin_key_is_set(
    client: AsyncClient, approval_box: ApprovalBox
) -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(admin_key="")
    approval_box.timeout_seconds = 0.5
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    r = await client.post(f"/v1/approvals/{ticket}/approve", headers={"X-Admin-Key": ""})
    assert r.status_code == 403
    assert (await waiting).status_code == 403  # times out: fail closed
    assert RAN == []


@pytest.mark.usefixtures("servers")
async def test_list_shows_what_waits_now(client: AsyncClient, approval_box: ApprovalBox) -> None:
    waiting = park(client)
    ticket = await next_ticket(approval_box)
    r = await client.get("/v1/approvals", params={"status": "pending"}, headers=ADMIN)
    assert r.status_code == 200
    assert [a["id"] for a in r.json()] == [ticket]
    assert r.json()[0]["arguments"]["to_account"] == "EB-555"
    await client.post(f"/v1/approvals/{ticket}/deny", headers=ADMIN)
    await waiting
    r = await client.get("/v1/approvals", params={"status": "pending"}, headers=ADMIN)
    assert r.json() == []


@pytest.mark.usefixtures("servers")
async def test_pending_row_left_by_a_restart_is_expired(
    client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # A row says "pending", but no call waits for it in this process (the gateway restarted).
    async with sessionmaker() as session:
        session.add(
            Approval(
                id="old-ticket",
                agent_id=1,
                server="bank",
                tool="transfer_money",
                arguments={"amount": 3000},
                status="pending",
                created_at=datetime.now(UTC),
            )
        )
        await session.commit()
    r = await client.post("/v1/approvals/old-ticket/approve", headers=ADMIN)
    assert r.status_code == 409  # nothing to approve: the call is gone
    assert (await ticket_row(sessionmaker, "old-ticket")).status == "expired"
    assert RAN == []


@pytest.mark.usefixtures("servers")
async def test_daily_limit_is_checked_after_approval(
    client: AsyncClient, approval_box: ApprovalBox, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # Rs 5,000 a day. Two Rs 3,000 transfers wait together and both get approved:
    # the first one fits, the second would make Rs 6,000, so the limit still stops it.
    limiter = fake_limiter(daily_limit_paise=5_000_00)
    app.dependency_overrides[get_limiter] = lambda: limiter
    first = park(client)
    one = await next_ticket(approval_box)
    second = park(client)
    two = await next_ticket(approval_box, seen={one})

    for ticket in (one, two):
        r = await client.post(f"/v1/approvals/{ticket}/approve", headers=ADMIN)
        assert r.status_code == 200
    answers = await asyncio.gather(first, second)

    assert sorted(a.status_code for a in answers) == [200, 403]
    assert len(RAN) == 1  # the bank saw only one
    assert await limiter.spent_today("test-bot") == 3_000_00


# ---------- step 4: the live feed (SSE) ----------


async def next_event(feed: AsyncGenerator[str]) -> str:
    return await anext(feed)


async def test_feed_sends_what_already_waits_then_new_calls() -> None:
    box = ApprovalBox(timeout_seconds=5.0, ping_seconds=5.0)
    box.pending["a1"] = {"id": "a1", "status": "pending"}  # parked before the screen opened
    feed = box.events()
    assert await anext(feed) == 'data: {"id": "a1", "status": "pending"}\n\n'

    later = asyncio.create_task(next_event(feed))  # the screen waits for the next event
    await asyncio.sleep(0.01)
    box.publish({"id": "b2", "status": "pending"})
    assert json.loads((await later).removeprefix("data: "))["id"] == "b2"

    await feed.aclose()  # the screen closes
    assert box.screens == set()  # and is forgotten


async def test_quiet_feed_sends_a_ping() -> None:
    box = ApprovalBox(timeout_seconds=5.0, ping_seconds=0.05)
    feed = box.events()
    assert await anext(feed) == ": ping\n\n"  # a comment line that keeps the connection open
    await feed.aclose()


@pytest.mark.usefixtures("servers")
async def test_stream_endpoint_shows_a_new_parked_call(
    client: AsyncClient, approval_box: ApprovalBox
) -> None:
    """The real endpoint over real HTTP (a stream needs a real server, not the in-memory
    test client, which waits for the whole answer before giving it back)."""
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=19104, log_level="warning"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.02)
    try:
        async with (
            httpx.AsyncClient(timeout=5.0) as http,
            http.stream("GET", "http://127.0.0.1:19104/v1/approvals/stream", headers=ADMIN) as r,
        ):
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/event-stream")
            waiting = park(client)  # an agent's big transfer, parked while we watch
            event: dict[str, Any] = {}
            async for line in r.aiter_lines():
                if line.startswith("data: "):
                    event = json.loads(line.removeprefix("data: "))
                    break
            assert event["status"] == "pending"
            assert event["tool"] == "transfer_money"
            assert event["arguments"]["amount"] == 3000
            await client.post(f"/v1/approvals/{event['id']}/deny", headers=ADMIN)
            await waiting
    finally:
        server.should_exit = True
        await task


async def test_stream_needs_the_admin_key(client: AsyncClient) -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(admin_key=ADMIN_KEY)
    r = await client.get("/v1/approvals/stream", headers=KEY)
    assert r.status_code == 403


def test_statuses_are_the_four_we_store() -> None:
    assert [s.value for s in ApprovalStatus] == ["pending", "approved", "denied", "expired"]
