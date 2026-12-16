import dataclasses

import pytest
from pydantic import ValidationError

from asg.basics.models import PolicyDecision, ToolCall


def test_dataclass_is_frozen() -> None:
    decision = PolicyDecision(allowed=True, reason="ok")
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.allowed = False  # type: ignore[misc]


def test_dataclass_defaults_are_not_shared() -> None:
    a = PolicyDecision(True, "a")
    b = PolicyDecision(True, "b")
    a.matched_rules.append("r1")
    assert b.matched_rules == []


def test_pydantic_parses_valid_json() -> None:
    call = ToolCall.model_validate_json('{"agent_id": "a1", "tool": "fs.read"}')
    assert call.tool == "fs.read"
    assert call.arguments == {}


@pytest.mark.parametrize(
    "payload",
    [
        {"agent_id": "", "tool": "fs.read"},  # empty agent id
        {"agent_id": "a1", "tool": "rm -rf /"},  # unsafe characters
        {"agent_id": "a1"},  # missing tool
    ],
)
def test_pydantic_rejects_bad_input(payload: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        ToolCall.model_validate(payload)
