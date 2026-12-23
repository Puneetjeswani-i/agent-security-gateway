"""The FastAPI app.

Spring twin: the @RestController plus the @SpringBootApplication class.

M2: /v1/tool-calls now needs a valid X-API-Key header (see auth.py).
Every known agent is still allowed. Real policy checks come in later milestones.

M4: the gateway is now also an MCP proxy. Agents send every MCP message to
POST /mcp (proxy.py); each tools/call is saved and can be read at GET /v1/traces
(traces.py).

Run it:  uv run fastapi dev src/asg/main.py
Docs:    http://127.0.0.1:8000/docs  (like Swagger UI in springdoc)
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI

from asg import pins, proxy, traces
from asg.auth import get_current_agent
from asg.config import Settings, get_settings
from asg.entities import Agent
from asg.models import Decision, ToolCallRequest, ToolCallResponse

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Code before `yield` runs at startup, after it at shutdown (like @PreDestroy)."""
    yield
    if proxy.get_tool_router.cache_info().currsize:  # only if the proxy was used
        await proxy.get_tool_router().http.aclose()  # close the connection pool


app = FastAPI(title="Agent Security Gateway", lifespan=lifespan)  # like SpringApplication.run
app.include_router(proxy.router)  # POST /mcp  (like registering another @RestController)
app.include_router(traces.router)  # GET /v1/traces
app.include_router(pins.router)  # M5: GET /v1/tools, POST /v1/tools/{name}/approve


@app.get("/health")  # like @GetMapping("/health"); open, no key needed
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/tool-calls")  # like @PostMapping("/v1/tool-calls")
def check_tool_call(
    request: ToolCallRequest,  # like @RequestBody @Valid ToolCallRequest request
    settings: Annotated[Settings, Depends(get_settings)],  # like @Autowired Settings settings
    agent: Annotated[Agent, Depends(get_current_agent)],  # runs first; 401 if no valid key
) -> ToolCallResponse:  # like ResponseEntity<ToolCallResponse>
    # M2: we now know WHO is calling (agent.name), but there are no rules yet.
    return ToolCallResponse(decision=Decision.ALLOW, reason="no rules yet")
