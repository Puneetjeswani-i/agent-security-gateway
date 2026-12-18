"""The FastAPI app (M1 skeleton).

Spring twin: the @RestController plus the @SpringBootApplication class.
For now every tool call is allowed. Real checks come in later milestones.

Run it:  uv run fastapi dev src/asg/main.py
Docs:    http://127.0.0.1:8000/docs  (like Swagger UI in springdoc)
"""

from typing import Annotated

from fastapi import Depends, FastAPI

from asg.config import Settings, get_settings
from asg.models import Decision, ToolCallRequest, ToolCallResponse

app = FastAPI(title="Agent Security Gateway")  # like SpringApplication.run(...)


@app.get("/health")  # like @GetMapping("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/tool-calls")  # like @PostMapping("/v1/tool-calls")
def check_tool_call(
    request: ToolCallRequest,  # like @RequestBody @Valid ToolCallRequest request
    settings: Annotated[Settings, Depends(get_settings)],  # like @Autowired Settings settings
) -> ToolCallResponse:  # like ResponseEntity<ToolCallResponse>
    # M1: no rules yet, so everything is allowed.
    return ToolCallResponse(decision=Decision.ALLOW, reason="no rules yet")
