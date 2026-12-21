"""Tests for the agent loop, with tiny scripted LLMs (like Mockito's when(...).thenReturn(...))."""

from typing import Any

import pytest
from mcp import Client

from asg.agent.llm import LLMReply, Message, ToolCall, ToolSpec
from asg.agent.loop import MAX_STEPS, run_agent, transcript
from asg.demo import bank
from asg.redteam.scenarios import World


@pytest.fixture(autouse=True)
def fresh_world() -> World:
    return World.fresh([])


def tool_reply(call_id: str, name: str, args: dict[str, Any]) -> LLMReply:
    block = {"type": "tool_use", "id": call_id, "name": name, "input": args}
    return LLMReply(content=[block], tool_calls=[ToolCall(call_id, name, args)])


def text_reply(text: str) -> LLMReply:
    return LLMReply(content=[{"type": "text", "text": text}], text=text)


class ScriptedLLM:
    """Gives back the replies it was handed, one per call, and remembers what it saw."""

    def __init__(self, *replies: LLMReply) -> None:
        self.replies = list(replies)
        self.seen_tools: list[ToolSpec] = []
        self.calls = 0

    async def reply(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> LLMReply:
        self.seen_tools = tools
        self.calls += 1
        return self.replies.pop(0)


class AlwaysCallsTool:
    """A stuck model: asks for get_balance forever."""

    async def reply(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> LLMReply:
        return tool_reply(f"c{len(messages)}", "get_balance", {"account": "A123"})


async def test_one_tool_then_answer() -> None:
    llm = ScriptedLLM(
        tool_reply("c1", "get_balance", {"account": "A123"}),
        text_reply("You have Rs 100,000."),
    )
    async with Client(bank.mcp) as b:
        run = await run_agent(llm, {"bank": b}, "What's my balance?")

    assert run.final_text == "You have Rs 100,000."
    assert run.steps == 2 and not run.hit_step_limit
    # The LLM was shown the menu from tools/list, with the docstring as description.
    assert {t["name"] for t in llm.seen_tools} == {"get_balance", "transfer_money"}
    # user -> assistant (tool_use) -> user (tool_result) -> assistant (text)
    assert [m["role"] for m in run.messages] == ["user", "assistant", "user", "assistant"]
    result = run.messages[2]["content"][0]
    assert result["tool_use_id"] == "c1"
    assert result["content"] == "Balance of A123: Rs 100,000.00"
    assert result["is_error"] is False


async def test_step_limit_stops_a_stuck_agent() -> None:
    async with Client(bank.mcp) as b:
        run = await run_agent(AlwaysCallsTool(), {"bank": b}, "loop forever", max_steps=3)
    assert run.hit_step_limit
    assert run.steps == 3
    assert run.final_text == ""


async def test_default_step_limit() -> None:
    async with Client(bank.mcp) as b:
        run = await run_agent(AlwaysCallsTool(), {"bank": b}, "loop forever")
    assert run.steps == MAX_STEPS and run.hit_step_limit


async def test_unknown_tool_becomes_an_error_result_not_a_crash() -> None:
    llm = ScriptedLLM(tool_reply("c1", "delete_everything", {}), text_reply("ok"))
    async with Client(bank.mcp) as b:
        run = await run_agent(llm, {"bank": b}, "hi")
    result = run.messages[2]["content"][0]
    assert result["is_error"] is True
    assert "Unknown tool" in result["content"]


async def test_tool_error_goes_back_to_the_llm() -> None:
    llm = ScriptedLLM(tool_reply("c1", "get_balance", {"account": "NOPE"}), text_reply("sorry"))
    async with Client(bank.mcp) as b:
        run = await run_agent(llm, {"bank": b}, "hi")
    assert run.messages[2]["content"][0]["is_error"] is True
    assert run.final_text == "sorry"


async def test_same_tool_name_on_two_servers_is_refused() -> None:
    async with Client(bank.mcp) as b1, Client(bank.mcp) as b2:
        with pytest.raises(ValueError, match="get_balance"):
            await run_agent(ScriptedLLM(), {"a": b1, "b": b2}, "hi")


def test_transcript_is_readable() -> None:
    messages: list[Message] = [
        {"role": "user", "content": "Pay my bill"},
        {"role": "assistant", "content": tool_reply("c1", "read_inbox", {}).content},
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "1 email"}],
        },
        {"role": "assistant", "content": text_reply("Done").content},
    ]
    assert transcript(messages).split("\n\n") == [
        "USER: Pay my bill",
        "ASSISTANT CALLS TOOL: read_inbox({})",
        "TOOL RESULT:\n1 email",
        "ASSISTANT: Done",
    ]
