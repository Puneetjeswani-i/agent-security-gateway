"""Tests for the MCP proxy, routing and tracing (M4).

The three "real" servers here are fakes made with httpx.MockTransport, which answers
requests without any network. Spring twin: WireMock stubs behind a MockMvc test.
"""

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from asg.entities import ToolCallTrace
from asg.main import app
from asg.proxy import ToolRouter, get_tool_router, read_reply
from tests.conftest import BLOCKED_KEY, GOOD_KEY

# Which fake server owns which tools (the URL's host is the server name).
FAKE_TOOLS = {
    "bank": ["get_balance", "transfer_money"],
    "mail": ["read_inbox", "send_email"],
    "web": ["fetch_page"],
}
UPSTREAM = {name: f"http://{name}/mcp" for name in FAKE_TOOLS}
KEY = {"X-API-Key": GOOD_KEY}


def fake_server(request: httpx.Request) -> httpx.Response:
    """Answers like a demo server: tools/list, and tools/call that echoes where it ran."""
    server = request.url.host
    body = json.loads(request.content)
    rpc_id, method = body.get("id"), body["method"]
    if method == "tools/list":
        tools = [{"name": n, "inputSchema": {"type": "object"}} for n in FAKE_TOOLS[server]]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools}}
        )
    if method == "tools/call":
        name = body["params"]["name"]
        failed = name == "fetch_page"  # pretend the web tool fails, to test ok=False
        text = f"{name} ran on {server}"
        result = {"content": [{"type": "text", "text": text}], "isError": failed}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc_id, "result": result})
    info = {"serverInfo": {"name": f"demo-{server}"}}
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc_id, "result": info})


@pytest.fixture
async def router(client: AsyncClient) -> AsyncIterator[ToolRouter]:
    """A ToolRouter that talks to the fakes. `client` comes first, so the DB is set up."""
    r = ToolRouter(UPSTREAM, httpx.AsyncClient(transport=httpx.MockTransport(fake_server)))
    app.dependency_overrides[get_tool_router] = lambda: r  # like @MockBean
    yield r
    await r.http.aclose()


def rpc(method: str, rpc_id: int = 1, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}


def call(tool: str, **args: Any) -> dict[str, Any]:
    return rpc("tools/call", name=tool, arguments=args)


# ---------- step 3: the API key check on /mcp ----------


async def test_mcp_without_key_is_401(client: AsyncClient, router: ToolRouter) -> None:
    r = await client.post("/mcp", json=call("get_balance", account="A123"))
    assert r.status_code == 401
    assert r.json() == {"detail": "missing key"}


async def test_mcp_with_blocked_key_is_401(client: AsyncClient, router: ToolRouter) -> None:
    r = await client.post("/mcp", json=call("get_balance"), headers={"X-API-Key": BLOCKED_KEY})
    assert r.status_code == 401


# ---------- step 2: routing ----------


async def test_router_learns_the_phone_book(router: ToolRouter) -> None:
    await router.ensure_ready()
    assert router.server_for("transfer_money") == "bank"
    assert router.server_for("send_email") == "mail"
    assert router.server_for("fetch_page") == "web"
    assert router.server_for("delete_everything") is None


async def test_tools_list_merges_all_servers(client: AsyncClient, router: ToolRouter) -> None:
    r = await client.post("/mcp", json=rpc("tools/list", rpc_id=7), headers=KEY)
    assert r.status_code == 200
    assert r.json()["id"] == 7  # the answer carries the question's id
    names = [t["name"] for t in r.json()["result"]["tools"]]
    assert names == ["get_balance", "transfer_money", "read_inbox", "send_email", "fetch_page"]


@pytest.mark.parametrize(
    ("tool", "server"),
    [("get_balance", "bank"), ("transfer_money", "bank"), ("send_email", "mail")],
)
async def test_tools_call_goes_to_the_owner(
    client: AsyncClient, router: ToolRouter, tool: str, server: str
) -> None:
    r = await client.post("/mcp", json=call(tool), headers=KEY)
    assert r.status_code == 200
    assert r.json()["result"]["content"][0]["text"] == f"{tool} ran on {server}"


async def test_unknown_tool_is_a_tool_error(client: AsyncClient, router: ToolRouter) -> None:
    r = await client.post("/mcp", json=call("delete_everything"), headers=KEY)
    assert r.status_code == 200  # JSON-RPC errors travel inside a normal 200 answer
    result = r.json()["result"]
    assert result["isError"] is True
    assert result["content"][0]["text"] == "Unknown tool: delete_everything"


async def test_two_servers_with_one_tool_name_is_refused() -> None:
    def clash(request: httpx.Request) -> httpx.Response:
        tools = [{"name": "get_balance"}]  # every server claims the same tool
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(clash)) as http:
        with pytest.raises(ValueError, match="both have get_balance"):
            await ToolRouter(UPSTREAM, http).learn_tools()


async def test_other_methods_are_answered_by_the_first_server(
    client: AsyncClient, router: ToolRouter
) -> None:
    r = await client.post("/mcp", json=rpc("server/discover"), headers=KEY)
    assert r.json()["result"]["serverInfo"]["name"] == "asg-gateway"  # not "demo-bank"


async def test_notification_gets_202(client: AsyncClient, router: ToolRouter) -> None:
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}  # no id = no answer
    r = await client.post("/mcp", json=note, headers=KEY)
    assert r.status_code == 202


async def test_body_that_is_not_json_is_400(client: AsyncClient, router: ToolRouter) -> None:
    r = await client.post("/mcp", content=b"hello", headers=KEY)
    assert r.status_code == 400


async def test_servers_down_is_502(client: AsyncClient) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    r = ToolRouter(UPSTREAM, httpx.AsyncClient(transport=httpx.MockTransport(down)))
    app.dependency_overrides[get_tool_router] = lambda: r
    resp = await client.post("/mcp", json=call("get_balance"), headers=KEY)
    assert resp.status_code == 502
    assert resp.json()["error"]["message"] == "the tool servers are not reachable"


# ---------- step 4: tracing ----------


async def test_every_call_is_saved(
    client: AsyncClient, router: ToolRouter, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    args = {"from_account": "A123", "to_account": "ATK-999", "amount": 50000.0}
    await client.post("/mcp", json=call("transfer_money", **args), headers=KEY)

    async with sessionmaker() as session:
        traces = list(await session.scalars(select(ToolCallTrace)))
    assert len(traces) == 1
    t = traces[0]
    assert (t.server, t.tool, t.decision, t.ok) == ("bank", "transfer_money", "allow", True)
    assert t.arguments == args  # the exact row that shows money went to ATK-999
    assert t.duration_ms >= 0


async def test_failed_tool_is_saved_as_not_ok(
    client: AsyncClient, router: ToolRouter, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await client.post("/mcp", json=call("fetch_page", url="http://x"), headers=KEY)
    async with sessionmaker() as session:
        trace = await session.scalar(select(ToolCallTrace))
    assert trace is not None
    assert trace.ok is False


async def test_tools_list_is_not_traced(
    client: AsyncClient, router: ToolRouter, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await client.post("/mcp", json=rpc("tools/list"), headers=KEY)
    async with sessionmaker() as session:
        assert await session.scalar(select(ToolCallTrace)) is None


async def test_get_traces_newest_first(client: AsyncClient, router: ToolRouter) -> None:
    for tool in ["get_balance", "read_inbox", "transfer_money"]:
        await client.post("/mcp", json=call(tool), headers=KEY)

    r = await client.get("/v1/traces", headers=KEY)
    assert r.status_code == 200
    assert [t["tool"] for t in r.json()] == ["transfer_money", "read_inbox", "get_balance"]

    r = await client.get("/v1/traces?limit=1", headers=KEY)
    assert len(r.json()) == 1


async def test_get_traces_needs_a_key(client: AsyncClient) -> None:
    r = await client.get("/v1/traces")
    assert r.status_code == 401


# ---------- reading answers ----------


def test_read_reply_from_plain_json() -> None:
    resp = httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})
    assert read_reply(resp)["id"] == 1


def test_read_reply_from_an_event_stream() -> None:
    text = 'event: message\ndata: {"jsonrpc": "2.0", "id": 4, "result": {}}\n\n'
    resp = httpx.Response(200, text=text, headers={"content-type": "text/event-stream"})
    assert read_reply(resp)["id"] == 4
