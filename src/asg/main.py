"""The FastAPI app.

Spring twin: the @RestController plus the @SpringBootApplication class.

M2: /v1/tool-calls now needs a valid X-API-Key header (see auth.py).
Every known agent is still allowed. Real policy checks come in later milestones.

Run it:  uv run fastapi dev src/asg/main.py
Docs:    http://127.0.0.1:8000/docs  (like Swagger UI in springdoc)
"""

from typing import Annotated

from fastapi import Depends, FastAPI

from asg.auth import get_current_agent
from asg.config import Settings, get_settings
from asg.entities import Agent
from asg.models import Decision, ToolCallRequest, ToolCallResponse

app = FastAPI(title="Agent Security Gateway")  # like SpringApplication.run(...)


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
