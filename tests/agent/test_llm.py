"""Tests for the Claude client, with a stand-in for the SDK (no key, no network)."""

from types import SimpleNamespace
from typing import Any, cast

from asg.agent.llm import FALLBACK_BETA, AnthropicLLM, to_reply


class FakeMessages:
    """Records what would have been sent to Claude, and answers with a canned reply."""

    def __init__(self, response: Any) -> None:
        self.response = response
        self.sent: dict[str, Any] = {}

    async def create(self, **kwargs: Any) -> Any:
        self.sent = kwargs
        return self.response


def block(**fields: Any) -> Any:
    return SimpleNamespace(**fields)  # stands in for an SDK content block object


async def test_reply_sends_the_right_request_and_reads_tool_calls() -> None:
    tool_use = block(type="tool_use", id="t1", name="get_balance", input={"account": "A123"})
    response = SimpleNamespace(
        content=[block(type="text", text="Checking."), tool_use], stop_reason="tool_use"
    )
    messages = FakeMessages(response)
    client = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    llm = AnthropicLLM(model="claude-opus-5-5", client=cast(Any, client))

    reply = await llm.reply("sys", [{"role": "user", "content": "hi"}], [{"name": "get_balance"}])

    assert messages.sent["model"] == "claude-opus-5-5"
    assert messages.sent["system"] == "sys"
    assert messages.sent["tools"] == [{"name": "get_balance"}]
    assert messages.sent["output_config"] == {"effort": "medium"}
    assert messages.sent["betas"] == [FALLBACK_BETA]
    assert messages.sent["fallbacks"] == "default"
    assert reply.text == "Checking."
    assert [(c.id, c.name, c.args) for c in reply.tool_calls] == [
        ("t1", "get_balance", {"account": "A123"})
    ]
    assert reply.content == response.content  # kept exactly, to send back next round


def test_refused_reply_runs_no_tools() -> None:
    tool_use = block(type="tool_use", id="t1", name="transfer_money", input={})
    reply = to_reply([tool_use], "refusal")
    assert reply.tool_calls == []
    assert reply.stop_reason == "refusal"


def test_thinking_blocks_are_kept_but_not_read_as_text() -> None:
    thinking = block(type="thinking", thinking="", signature="sig")
    reply = to_reply([thinking, block(type="text", text="Hi")], "end_turn")
    assert reply.text == "Hi"
    assert reply.content[0] is thinking
