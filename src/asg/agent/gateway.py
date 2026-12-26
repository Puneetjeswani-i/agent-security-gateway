"""Connect an agent to the gateway instead of to the servers (M4 step 5).

This is the only change on the agent's side: one address (the gateway on port
8000) instead of three, plus the X-API-Key header. The agent loop stays the same.

Spring AI twin:

    McpSyncClient client = McpClient.sync(
        HttpClientStreamableHttpTransport.builder("http://localhost:8000")
            .customizeRequest(r -> r.header("X-API-Key", apiKey))
            .build()).build();
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2  # the HTTP library the mcp SDK uses (a fork of httpx, same API)
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from asg.config import get_settings


def _timeout() -> httpx2.Timeout:
    """30 s for everything, except reading the answer: M7 can park a call for up to
    ASG_APPROVAL_TIMEOUT_SECONDS while a person decides, so wait a bit longer than that."""
    return httpx2.Timeout(30.0, read=get_settings().approval_timeout_seconds + 30.0)


@asynccontextmanager
async def gateway_client(url: str, api_key: str) -> AsyncIterator[Client]:
    """An MCP client that sends every message to the gateway, with the agent's key."""
    if not api_key:
        raise ValueError(
            "No gateway key. Register an agent (python -m asg.register_agent red-team-bot) "
            "and put its key in .env as ASG_GATEWAY_API_KEY."
        )
    # The HTTP client carries the key on every request, like a default header on WebClient.
    async with (
        httpx2.AsyncClient(headers={"X-API-Key": api_key}, timeout=_timeout()) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        yield client
