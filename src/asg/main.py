"""The FastAPI app.

Spring twin: the @RestController plus the @SpringBootApplication class.

M2: /v1/tool-calls now needs a valid X-API-Key header (see auth.py).
Every known agent is still allowed. Real policy checks come in later milestones.

M4: the gateway is now also an MCP proxy. Agents send every MCP message to
POST /mcp (proxy.py); each tools/call is saved and can be read at GET /v1/traces
(traces.py).

M6: policies.yaml is loaded once at startup (lifespan) into app.state.policy. Every
tools/call through /mcp, and every check on /v1/tool-calls, is judged by it.

M6 part 2: /mcp also applies a speed limit and a daily money limit, kept in Redis
(limits.py). /v1/tool-calls only answers what the rules say, so it uses no limits.

M7: a call the rules mark needs_approval now waits on /mcp for an admin
(approvals.py: GET /v1/approvals, POST /v1/approvals/{id}/approve or /deny, and the
live feed GET /v1/approvals/stream). /v1/tool-calls still only answers the decision.

M9 part 1: /mcp now checks every tool result for prompt injection and spotlights it
(injection.py). The tier 2 model is loaded at startup, so the first email is not slow.

Run it:  uv run fastapi dev src/asg/main.py
Docs:    http://127.0.0.1:8000/docs  (like Swagger UI in springdoc)
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI

from asg import approvals, injection, limits, pins, proxy, traces
from asg.auth import get_current_agent
from asg.config import get_settings
from asg.entities import Agent
from asg.models import Decision, ToolCallRequest, ToolCallResponse
from asg.policy import PolicyFile, evaluate, get_policy, load_policy

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("asg.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Code before `yield` runs at startup (like @PostConstruct), after it at shutdown
    (like @PreDestroy)."""
    # M6: read the rules once. A missing or broken file raises PolicyError here, so the
    # gateway does not start at all: no rules must never mean "allow everything".
    policy_file = get_settings().policy_file
    app.state.policy = load_policy(policy_file)
    log.info("loaded %d policy rules from %s", len(app.state.policy.rules), policy_file)
    # M9: load the injection model now (on a worker thread, it takes seconds). If the
    # 'classifier' extra is missing this raises, and the gateway does not start: better
    # than quietly running without the check you asked for.
    await asyncio.to_thread(injection.get_guard().warm_up)
    yield
    if proxy.get_tool_router.cache_info().currsize:  # only if the proxy was used
        await proxy.get_tool_router().http.aclose()  # close the connection pool
    if limits.get_limiter.cache_info().currsize:  # M6 part 2: close the Redis pool
        await limits.get_limiter().aclose()


app = FastAPI(title="Agent Security Gateway", lifespan=lifespan)  # like SpringApplication.run
app.include_router(proxy.router)  # POST /mcp  (like registering another @RestController)
app.include_router(traces.router)  # GET /v1/traces
app.include_router(pins.router)  # M5: GET /v1/tools, POST /v1/tools/{name}/approve
app.include_router(approvals.router)  # M7: /v1/approvals, approve, deny and the live feed


@app.get("/health")  # like @GetMapping("/health"); open, no key needed
def health() -> dict[str, str]:
    return {"status": "ok"}


REASONS: dict[Decision, str] = {
    Decision.ALLOW: "allowed by policy",
    Decision.DENY: "blocked by policy",
    Decision.NEEDS_APPROVAL: "needs a person's approval",
}


@app.post("/v1/tool-calls")  # like @PostMapping("/v1/tool-calls")
def check_tool_call(
    request: ToolCallRequest,  # like @RequestBody @Valid ToolCallRequest request
    policy: Annotated[PolicyFile, Depends(get_policy)],  # like @Autowired PolicyFile policy
    agent: Annotated[Agent, Depends(get_current_agent)],  # runs first; 401 if no valid key
) -> ToolCallResponse:  # like ResponseEntity<ToolCallResponse>
    # M6: the same rules the /mcp proxy uses. This endpoint only answers; it runs nothing.
    decision = evaluate(policy, request.tool, request.args)
    return ToolCallResponse(decision=decision, reason=REASONS[decision])
