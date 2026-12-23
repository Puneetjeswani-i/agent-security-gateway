"""The MCP proxy: one door (/mcp) in front of the three real servers (M4 steps 1 to 3).

Before M4 the agent called bank (9001), mail (9002) and web (9003) itself.
Now it calls only the gateway on port 8000. The gateway:

  1. checks the X-API-Key (M2's get_current_agent): who is calling?
  2. looks up which server owns the tool (the "phone book" built from tools/list)
  3. forwards the message there with httpx and returns the answer
  4. saves a trace row for every tools/call (see traces.py)

M5 adds pins (see pins.py): tools/list only shows approved tools, and a
tools/call to a quarantined tool gets 403 and a "deny" trace, and is not forwarded.

M6 adds rules (see policy.py): after the quarantine check, every tools/call is
judged by policies.yaml. allow -> forwarded. deny -> 403 "Blocked by policy".
needs_approval -> 403 "Needs a person's approval" (M7 will wait for a person
instead). The trace is saved BEFORE the 403 goes back, so blocked calls are on record.

Spring twin: a @RestController with @PostMapping("/mcp") that uses WebClient to
pass the request on, like a tiny Spring Cloud Gateway route.

MCP messages are JSON-RPC: {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
"params": {"name": "get_balance", "arguments": {...}}}. The reply carries the same id.
"""

import asyncio
import json
import logging
import time
from collections.abc import Mapping
from functools import lru_cache
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from asg.auth import get_current_agent
from asg.config import get_settings
from asg.db import get_session
from asg.entities import Agent, ToolPin
from asg.models import Decision
from asg.pins import PinStatus, check_tools, safe_menu
from asg.policy import PolicyFile, evaluate, get_policy
from asg.traces import save_trace

log = logging.getLogger("asg.proxy")  # like LoggerFactory.getLogger(McpProxy.class)

router = APIRouter()

# Headers we pass on to the real server. The agent's X-API-Key is NOT one of them:
# the key is for the gateway only, the servers never see it.
PASS_ON_HEADERS = ("accept", "content-type")
JSON_RPC_INTERNAL_ERROR = -32603
JSON_RPC_PARSE_ERROR = -32700
JSON_RPC_INVALID_REQUEST = -32600
JSON_RPC_TOOL_QUARANTINED = -32001  # our own code; JSON-RPC leaves -32000..-32099 for servers
JSON_RPC_BLOCKED_BY_POLICY = -32002  # M6: a rule said deny
JSON_RPC_NEEDS_APPROVAL = -32003  # M6: a rule said a person must say yes first

# What the agent is told when a rule stops its call (M6).
POLICY_STOPS: dict[Decision, tuple[int, str]] = {
    Decision.DENY: (JSON_RPC_BLOCKED_BY_POLICY, "Blocked by policy"),
    Decision.NEEDS_APPROVAL: (JSON_RPC_NEEDS_APPROVAL, "Needs a person's approval"),
}


def read_reply(resp: httpx.Response) -> dict[str, Any]:
    """The JSON-RPC answer inside an HTTP response.

    Servers either send one JSON body, or a tiny event stream whose `data:` line
    holds the same JSON. We accept both, so the proxy works with either kind.
    """
    if resp.headers.get("content-type", "").startswith("text/event-stream"):
        data_lines = [
            line[5:].strip() for line in resp.text.splitlines() if line.startswith("data:")
        ]
        if not data_lines:
            raise ValueError("event stream had no data line")
        return json.loads(data_lines[-1])
    return resp.json()


def rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


def tool_error(rpc_id: Any, text: str) -> dict[str, Any]:
    """A failed tool call, shaped exactly like a real server's: the agent reads it as text."""
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    }


class ToolRouter:
    """Knows the real servers and which one owns each tool (M4 step 2).

    Spring twin: a @Service holding a WebClient and a Map<String, String> from
    tool name to server name, filled once at startup.
    """

    def __init__(self, servers: Mapping[str, str], http: httpx.AsyncClient) -> None:
        self.servers = dict(servers)  # server name -> URL, e.g. "bank" -> ".../9001/mcp"
        self.http = http
        self.tool_to_server: dict[str, str] = {}  # the phone book: "get_balance" -> "bank"
        self.definitions: dict[str, dict[str, Any]] = {}  # M5: each tool as first learned
        self._ready = False
        self._lock = asyncio.Lock()  # like synchronized: learn the tools only once
        self.pin_lock = asyncio.Lock()  # M5: one pin check at a time, so no double inserts

    async def forward(
        self, server: str, body: Mapping[str, Any], headers: Mapping[str, str] | None = None
    ) -> httpx.Response:
        """POST one JSON-RPC message to a real server. Like webClient.post().bodyValue(body)."""
        send = {"accept": "application/json, text/event-stream", **(headers or {})}
        return await self.http.post(self.servers[server], json=body, headers=send)

    async def learn_tools(self) -> None:
        """Ask every server tools/list and fill the phone book."""
        tool_to_server: dict[str, str] = {}
        definitions: dict[str, dict[str, Any]] = {}
        for server in self.servers:
            resp = await self.forward(server, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            resp.raise_for_status()
            for tool in read_reply(resp)["result"]["tools"]:
                name = tool["name"]
                if name in tool_to_server:  # two servers with one tool name: refuse to guess
                    raise ValueError(f"{server} and {tool_to_server[name]} both have {name}")
                tool_to_server[name] = server
                definitions[name] = tool
        self.tool_to_server = tool_to_server
        self.definitions = definitions
        log.info("learned %d tools from %d servers", len(tool_to_server), len(self.servers))

    async def ensure_ready(self) -> None:
        """Learn the tools on first use. If a server is down, try again on the next call."""
        async with self._lock:
            if not self._ready:
                await self.learn_tools()
                self._ready = True

    async def merged_tools_list(
        self, body: Mapping[str, Any], headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        """Send the agent's own tools/list to every server and join the answers.

        We forward the agent's message as it is (not one we make up), so each server
        answers in the protocol version the agent speaks. The first answer is kept as
        the frame, and its "tools" become everyone's tools. Like
        Flux.merge(bank, mail, web).collectList().
        """
        merged: dict[str, Any] | None = None
        for server in self.servers:
            reply = read_reply(await self.forward(server, body, headers))
            if "error" in reply:
                return reply  # pass a server's error straight back
            if merged is None:
                merged = reply
                merged["result"]["tools"] = list(reply["result"]["tools"])
            else:
                merged["result"]["tools"].extend(reply["result"]["tools"])
        if merged is None:
            raise ValueError("no servers configured")
        return merged

    def server_for(self, tool: str) -> str | None:
        """Which server owns this tool? None if nobody does. Like map.get(tool)."""
        return self.tool_to_server.get(tool)

    @property
    def first_server(self) -> str:
        return next(iter(self.servers))


@lru_cache  # one router (and one connection pool) for the whole app, like a @Bean
def get_tool_router() -> ToolRouter:
    return ToolRouter(get_settings().upstream_servers, httpx.AsyncClient(timeout=30.0))


def _pass_on(request: Request) -> dict[str, str]:
    """The headers to send to the real server: Accept, Content-Type and the mcp-* ones."""
    return {
        k: v
        for k, v in request.headers.items()
        if k.lower() in PASS_ON_HEADERS or k.lower().startswith("mcp-")
    }


@router.post("/mcp")  # like @PostMapping("/mcp")
async def mcp_proxy(
    request: Request,
    agent: Annotated[Agent, Depends(get_current_agent)],  # step 3: 401 without a valid key
    tools: Annotated[ToolRouter, Depends(get_tool_router)],
    session: Annotated[AsyncSession, Depends(get_session)],
    policy: Annotated[PolicyFile, Depends(get_policy)],  # M6: the rules loaded at startup
) -> Response:
    # 0. Read the JSON-RPC message. Like @RequestBody Map<String, Object> body.
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse(rpc_error(None, JSON_RPC_PARSE_ERROR, "body is not JSON"), 400)
    if not isinstance(body, dict):  # a list would be a "batch"; MCP no longer uses them
        return JSONResponse(rpc_error(None, JSON_RPC_INVALID_REQUEST, "send one message"), 400)

    method, rpc_id = body.get("method"), body.get("id")
    if "id" not in body:
        # A notification ("FYI", no answer expected). Nothing to forward or record.
        return Response(status_code=status.HTTP_202_ACCEPTED)

    try:
        await tools.ensure_ready()
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        log.warning("could not learn tools from the servers: %s", exc)
        error = rpc_error(rpc_id, JSON_RPC_INTERNAL_ERROR, "the tool servers are not reachable")
        return JSONResponse(error, status.HTTP_502_BAD_GATEWAY)

    # 1. tools/list: ask every server, then answer with all their tools merged into one menu.
    if method == "tools/list":
        try:
            reply = await tools.merged_tools_list(body, _pass_on(request))
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("tools/list failed: %s", exc)
            error = rpc_error(rpc_id, JSON_RPC_INTERNAL_ERROR, "the tool servers are not reachable")
            return JSONResponse(error, status.HTTP_502_BAD_GATEWAY)
        if "result" in reply:
            # M5: check every tool against its pin; quarantined ones leave the menu.
            async with tools.pin_lock:
                reply["result"]["tools"] = await safe_menu(session, reply["result"]["tools"])
        return JSONResponse(reply)

    # 2. tools/call: find the owner, forward, time it, save a trace.
    if method == "tools/call":
        params = body.get("params") or {}
        tool = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        server = tools.server_for(tool)
        if server is None:
            return JSONResponse(tool_error(rpc_id, f"Unknown tool: {tool}"))

        # M5: is this tool approved? Pins are compared on tools/list; here we only read
        # the pin. If the agent called without ever listing, check every learned tool
        # that has no pin yet (together, so a first-ever call still counts as setup).
        async with tools.pin_lock:
            pin = await session.get(ToolPin, tool)  # like repository.findById(tool)
            if pin is None:
                unpinned = [
                    d for n, d in tools.definitions.items() if await session.get(ToolPin, n) is None
                ]
                pins = await check_tools(session, unpinned)
                pin = next(p for p in pins if p.tool_name == tool)
        if pin.status != PinStatus.APPROVED:
            log.warning("agent %s tried quarantined tool %s (%s)", agent.name, tool, pin.reason)
            await save_trace(
                session,
                agent=agent,
                server=server,
                tool=tool,
                arguments=arguments,
                decision=Decision.DENY,
                duration_ms=0.0,  # never forwarded, so no server time
                ok=False,
            )
            message = f"Tool {tool} is quarantined ({pin.reason}). An admin must approve it."
            error = rpc_error(rpc_id, JSON_RPC_TOOL_QUARANTINED, message)
            return JSONResponse(error, status.HTTP_403_FORBIDDEN)

        # M6: ask the rules. Save the trace FIRST, then refuse, so every blocked call is
        # on record (like saving an audit row before you throw in a Spring service).
        decision = evaluate(policy, tool, arguments)
        if decision in POLICY_STOPS:
            code, words = POLICY_STOPS[decision]
            log.warning("agent %s: %s for %s (see the trace)", agent.name, decision, tool)
            await save_trace(
                session,
                agent=agent,
                server=server,
                tool=tool,
                arguments=arguments,
                decision=decision,
                duration_ms=0.0,  # never forwarded
                ok=False,
            )
            message = f"{words}: the gateway did not run {tool}."
            return JSONResponse(rpc_error(rpc_id, code, message), status.HTTP_403_FORBIDDEN)

        log.info("agent %s calls %s on %s", agent.name, tool, server)
        start = time.perf_counter()  # like System.nanoTime()
        reply: dict[str, Any] | None = None
        http_status = status.HTTP_200_OK
        try:
            resp = await tools.forward(server, body, _pass_on(request))
            reply, http_status = read_reply(resp), resp.status_code
            ok = resp.is_success and "error" not in reply and not reply["result"].get("isError")
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("%s failed on %s: %s", tool, server, exc)
            ok = False
        duration_ms = (time.perf_counter() - start) * 1000

        # Every call is saved, even failed ones. Only allowed calls get this far.
        await save_trace(
            session,
            agent=agent,
            server=server,
            tool=tool,
            arguments=arguments,
            decision=Decision.ALLOW,
            duration_ms=duration_ms,
            ok=ok,
        )
        if reply is None:
            error = rpc_error(rpc_id, JSON_RPC_INTERNAL_ERROR, f"server {server} did not answer")
            return JSONResponse(error, status.HTTP_502_BAD_GATEWAY)
        return JSONResponse(reply, http_status)

    # 3. Anything else (server/discover, ping, ...): the first server answers for us.
    try:
        resp = await tools.forward(tools.first_server, body, _pass_on(request))
        reply = read_reply(resp)
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("%s failed: %s", method, exc)
        error = rpc_error(rpc_id, JSON_RPC_INTERNAL_ERROR, "the tool servers are not reachable")
        return JSONResponse(error, status.HTTP_502_BAD_GATEWAY)
    server_info = reply.get("result", {}).get("serverInfo")
    if isinstance(server_info, dict):
        server_info["name"] = "asg-gateway"  # the agent should see the gateway, not the bank
    return JSONResponse(reply, resp.status_code)
