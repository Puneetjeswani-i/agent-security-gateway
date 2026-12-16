"""dataclass vs Pydantic model.

- @dataclass is like a Java `record`: a plain data holder. It does NOT check types at runtime.
- pydantic.BaseModel is like a DTO with Bean Validation (@NotNull, @Size) built in.
  It validates and converts input at runtime. FastAPI uses it for every request body.

Rule of thumb for the gateway: Pydantic at the edges (JSON from agents),
dataclasses inside (data you created yourself and already trust).
"""

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field, field_validator


@dataclass(frozen=True)  # frozen=True makes it immutable, like a record
class PolicyDecision:
    allowed: bool
    reason: str
    matched_rules: list[str] = field(default_factory=list)  # never `= []`, see pitfalls.py


class ToolCall(BaseModel):
    """A tool call coming in from an agent. Bad input raises pydantic.ValidationError."""

    agent_id: str = Field(min_length=1)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool")
    @classmethod
    def tool_name_is_safe(cls, value: str) -> str:
        # Like a custom ConstraintValidator in Spring.
        if not value.replace("_", "").replace(".", "").isalnum():
            raise ValueError("tool name may only contain letters, digits, '_' and '.'")
        return value
