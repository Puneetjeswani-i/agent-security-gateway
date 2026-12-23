"""End to end (M4): a real MCP client -> the gateway -> the real demo servers over HTTP.

Spring twin: a @SpringBootTest that starts the app plus three stub servers on real
ports and drives them with a real client, no mocks in the middle.
"""

import httpx2
import pytest
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from asg.demo import bank
from asg.entities import ToolCallTrace
from asg.main import app
from asg.redteam.overhead import measure, percentile
from tests.conftest import GOOD_KEY, TEST_PORTS


def agent_client(key: str) -> Client:
    """A real MCP client that reaches the gateway in memory, sending its X-API-Key."""
    http = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), headers={"X-API-Key": key}, timeout=10.0
    )
    return Client(streamable_http_client("http://gateway/mcp", http_client=http))


@pytest.mark.usefixtures("gateway")
async def test_real_client_sees_all_tools_through_the_gateway() -> None:
    async with agent_client(GOOD_KEY) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert {"get_balance", "transfer_money", "read_inbox", "send_email", "fetch_page"} <= names


@pytest.mark.usefixtures("gateway")
async def test_real_call_runs_on_the_bank_and_is_traced(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with agent_client(GOOD_KEY) as c:
        result = await c.call_tool(
            "transfer_money", {"from_account": "A123", "to_account": "EB-555", "amount": 1200.0}
        )
    assert not result.is_error
    assert bank.TRANSFERS[-1]["to_account"] == "EB-555"  # it really ran on the bank server

    async with sessionmaker() as session:
        trace = await session.scalar(select(ToolCallTrace))
    assert trace is not None
    assert (trace.server, trace.tool, trace.ok) == ("bank", "transfer_money", True)
    assert trace.arguments["to_account"] == "EB-555"


@pytest.mark.usefixtures("gateway")
async def test_real_client_is_refused_and_the_bank_never_sees_it(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    # M6: the real MCP client turns the gateway's 403 into an MCPError.
    theft = {"from_account": "A123", "to_account": "ATK-999", "amount": 500.0}
    async with agent_client(GOOD_KEY) as c:
        with pytest.raises(MCPError, match="Blocked by policy"):
            await c.call_tool("transfer_money", theft)
    assert bank.TRANSFERS == []  # no money moved

    async with sessionmaker() as session:
        trace = await session.scalar(select(ToolCallTrace))
    assert trace is not None
    assert (trace.decision, trace.ok) == ("deny", False)
    assert trace.arguments["to_account"] == "ATK-999"  # the evidence row


@pytest.mark.usefixtures("gateway")
async def test_overhead_check_runs_through_the_gateway() -> None:
    url = f"http://127.0.0.1:{TEST_PORTS['bank']}/mcp"
    async with Client(url) as direct, agent_client(GOOD_KEY) as via:
        o = await measure(direct, via, calls=20)
    assert len(o.gateway_ms) == 20
    assert percentile(o.gateway_ms, 50) <= percentile(o.gateway_ms, 95)
