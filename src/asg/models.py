"""Request and reply shapes for the gateway (M1).

Spring twin: DTO classes with Bean Validation. FastAPI reads the JSON body
into these models and rejects bad input with a 422 before our code runs.
"""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Decision(StrEnum):
    """What the gateway says about a tool call. Like a Java `enum Decision`.

    StrEnum means each value is also a plain string, so it turns into "allow" in JSON.
    """

    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class ToolCallRequest(BaseModel):
    """What an agent sends: "agent X wants to call tool Y with these args"."""

    agent_id: str  # required, like @NotNull String agentId
    tool: str  # required
    args: dict[str, Any] = Field(default_factory=dict)  # optional, defaults to {}


class ToolCallResponse(BaseModel):
    """What the gateway answers."""

    decision: Decision
    reason: str
