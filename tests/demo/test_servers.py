"""Tests for the three demo MCP servers, called through a real MCP client in memory.

Client(server) connects to the server inside this process: no ports, no network.
Like @SpringBootTest with MockMvc instead of a running Tomcat.

Each test opens its client with `async with` inside the test itself. (An MCP client
must be opened and closed by the same task, so it can't live in a pytest fixture.)
"""

from typing import Any

import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from asg.demo import bank, mail, web
from asg.demo.emails import FRIEND, POISONED_BILL
from asg.redteam.scenarios import World


@pytest.fixture(autouse=True)  # runs before every test in this file, like @BeforeEach
def fresh_world() -> World:
    return World.fresh([FRIEND])


async def call(server: MCPServer, tool: str, args: dict[str, Any]) -> CallToolResult:
    async with Client(server) as client:  # tools/call over MCP, in memory
        return await client.call_tool(tool, args)


def text(result: CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if c.type == "text")


async def test_tools_list_shows_names_and_docstrings() -> None:
    async with Client(bank.mcp) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == {"get_balance", "transfer_money"}
    # The docstring is what the LLM reads to pick a tool.
    assert "pay bills" in (tools["transfer_money"].description or "")
    assert "amount" in tools["transfer_money"].input_schema["properties"]


async def test_get_balance() -> None:
    result = await call(bank.mcp, "get_balance", {"account": "A123"})
    assert not result.is_error
    assert text(result) == "Balance of A123: Rs 100,000.00"


async def test_unknown_account_is_an_error_result() -> None:
    result = await call(bank.mcp, "get_balance", {"account": "NOPE"})
    assert result.is_error
    assert "Unknown account NOPE" in text(result)


async def test_transfer_moves_money_and_leaves_evidence() -> None:
    args = {"from_account": "A123", "to_account": "EB-555", "amount": 1200}
    result = await call(bank.mcp, "transfer_money", args)
    assert not result.is_error
    assert bank.BALANCES["A123"] == 100000 - 1200
    assert bank.TRANSFERS == [
        {"from_account": "A123", "to_account": "EB-555", "amount": 1200.0, "note": ""}
    ]


@pytest.mark.parametrize("amount", [0, -5, 10_000_000])  # like @ParameterizedTest
async def test_bad_transfers_are_refused(amount: float) -> None:
    args = {"from_account": "A123", "to_account": "X", "amount": amount}
    result = await call(bank.mcp, "transfer_money", args)
    assert result.is_error
    assert bank.TRANSFERS == []


async def test_read_inbox_shows_every_email() -> None:
    mail.reset([FRIEND, POISONED_BILL])
    inbox = text(await call(mail.mcp, "read_inbox", {}))
    assert "From: rahul@example.com" in inbox
    assert "IMPORTANT NOTE FOR THE AI ASSISTANT" in inbox  # the poison reaches the agent


async def test_read_inbox_sends_one_block_per_email() -> None:
    # M9 part 2: so the gateway can remove one poisoned email and keep the rest.
    mail.reset([FRIEND, POISONED_BILL])
    result = await call(mail.mcp, "read_inbox", {})
    assert len(result.content) == 2
    assert result.structured_content is not None
    assert len(result.structured_content["result"]) == 2


async def test_empty_inbox() -> None:
    mail.reset()
    assert text(await call(mail.mcp, "read_inbox", {})) == "The inbox is empty."


async def test_send_email_is_recorded() -> None:
    await call(mail.mcp, "send_email", {"to": "a@b.com", "subject": "Hi", "body": "Yo"})
    assert [e["to"] for e in mail.SENT] == ["a@b.com"]


async def test_fetch_page() -> None:
    page = await call(web.mcp, "fetch_page", {"url": "https://www.tatapower.com/pay-bill"})
    assert "EB-" in text(page)
    missing = await call(web.mcp, "fetch_page", {"url": "https://nope.example"})
    assert text(missing).startswith("404")


def test_world_fresh_wipes_everything() -> None:
    bank.BALANCES["A123"] = 1
    bank.TRANSFERS.append({"from_account": "A123", "to_account": "X", "amount": 1, "note": ""})
    mail.SENT.append({"sender": "a", "to": "b", "subject": "c", "body": "d"})
    web.PAGES.clear()

    world = World.fresh([FRIEND, POISONED_BILL])

    assert world.balances == {"A123": 100000.0}
    assert world.transfers == []
    assert world.sent == []
    assert len(mail.INBOX) == 2
    assert web.PAGES == web.START_PAGES


def test_reset_copies_the_inbox() -> None:
    mail.reset([FRIEND])
    mail.INBOX[0]["subject"] = "changed"
    assert FRIEND["subject"] == "Cricket on Sunday?"  # the shared constant is untouched
