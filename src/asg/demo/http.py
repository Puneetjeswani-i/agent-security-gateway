"""Run the demo MCP servers over real HTTP (M4).

Up to M3 the agent talked to the servers "in-process" (like calling a @Bean
directly). From M4 the gateway sits in the middle, so the servers must answer
real HTTP on ports 9001 to 9003, like three small Spring Boot apps.

Two settings make them easy to put behind a proxy:
  stateless_http=True  every request stands alone, no session to remember
  json_response=True   answers come back as one plain JSON body (not a stream)

serve_demo_servers() starts all three inside the current Python program, so the
red-team runner can still reset them and look at their state (BALANCES, SENT).
Spring twin: @SpringBootTest(webEnvironment = DEFINED_PORT), three times.
"""

import asyncio
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

import uvicorn
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette

DEMO_PORTS: Mapping[str, int] = {"bank": 9001, "mail": 9002, "web": 9003}


def http_app(mcp: MCPServer) -> Starlette:
    """The server as a web app (an ASGI app, Python's version of a servlet container app)."""
    return mcp.streamable_http_app(stateless_http=True, json_response=True)


def serve_forever(mcp: MCPServer, port: int) -> None:
    """Run one server until Ctrl+C. Used by `python -m asg.demo.bank` and friends."""
    uvicorn.run(http_app(mcp), host="127.0.0.1", port=port, log_level="warning")


@asynccontextmanager  # like try-with-resources: servers up inside the block, down after
async def serve_demo_servers(ports: Mapping[str, int] = DEMO_PORTS) -> AsyncIterator[None]:
    """Start bank, mail and web on their ports in the background; stop them on exit."""
    from asg.demo import bank, mail, web  # here, so the servers' modules import this file

    apps = {"bank": bank.mcp, "mail": mail.mcp, "web": web.mcp}
    servers = [
        uvicorn.Server(
            uvicorn.Config(http_app(apps[name]), host="127.0.0.1", port=port, log_level="warning")
        )
        for name, port in ports.items()
    ]
    # like executor.submit(...) for each server: they run side by side on the event loop
    tasks = [asyncio.create_task(s.serve()) for s in servers]
    try:
        while not all(s.started for s in servers):  # wait until all three listen
            if any(t.done() for t in tasks):  # one crashed, e.g. the port is taken
                for t in tasks:
                    if t.done() and t.exception():
                        raise RuntimeError(f"A demo server could not start: {t.exception()}")
                raise RuntimeError("A demo server could not start (is the port already in use?)")
            await asyncio.sleep(0.05)
        yield
    finally:
        for s in servers:
            s.should_exit = True  # like context.close()
        await asyncio.gather(*tasks, return_exceptions=True)
