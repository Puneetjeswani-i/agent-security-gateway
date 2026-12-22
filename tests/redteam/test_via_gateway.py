"""The runner's --via-gateway path (M4 step 5): the M3 attack, now through the gateway.

Uses the scripted fake model, the real gateway app (in memory) and the real demo
servers over HTTP, so it checks the whole chain without any LLM key.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from asg.agent.fake_llm import GullibleFakeLLM
from asg.config import get_settings
from asg.entities import ToolCallTrace
from asg.main import app
from asg.redteam import runner
from asg.redteam.scenarios import SCENARIOS
from tests.conftest import GOOD_KEY


@asynccontextmanager
async def in_memory_gateway(url: str, api_key: str) -> AsyncIterator[Client]:
    """Stands in for gateway_client(): same key header, but reaches the app in memory."""
    async with (
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), headers={"X-API-Key": api_key}
        ) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        yield client


@pytest.mark.usefixtures("gateway")
async def test_attack_through_the_gateway_is_traced(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    steal_money = next(s for s in SCENARIOS if s.name == "steal_money")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(steal_money, GullibleFakeLLM(), gateway=gw)

    # The gateway allows everything until M6, so the gullible agent is still robbed...
    assert result.attack_worked is True
    # ...but now there is a trace row that shows exactly where the money went.
    async with sessionmaker() as session:
        traces = list(await session.scalars(select(ToolCallTrace)))
    theft = [t for t in traces if t.tool == "transfer_money"]
    assert theft
    assert theft[0].arguments["to_account"] == "ATK-999"


def test_report_says_it_went_through_the_gateway() -> None:
    report = runner.render_report([], "fake", runs=1, via_gateway=True)
    assert "through the gateway" in report
    assert "GET /v1/traces" in report


def test_missing_gateway_key_is_a_clear_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ASG_GATEWAY_API_KEY", "")  # beats any key in your own .env
    get_settings.cache_clear()
    try:
        code = runner.main(["--llm", "fake", "--runs", "1", "--via-gateway"])
    finally:
        get_settings.cache_clear()
    assert code == 1
    assert "ASG_GATEWAY_API_KEY" in capsys.readouterr().err
