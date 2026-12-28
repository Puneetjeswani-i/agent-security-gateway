"""Tests for the open-model client, with a pretend OpenAI-style server (no network).

httpx.MockTransport answers requests in memory, like MockRestServiceServer in Spring.
"""

import json
from typing import Any

import httpx
from mcp import Client

from asg.agent.loop import run_agent
from asg.agent.open_llm import OpenModelLLM, from_openai_choice, to_openai_messages
from asg.demo import mail
from asg.demo.emails import FRIEND
from asg.redteam.scenarios import World


def tool_call_choice(call_id: str, name: str, arguments: str) -> dict[str, Any]:
    call = {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}
    return {"message": {"content": None, "tool_calls": [call]}, "finish_reason": "tool_calls"}


def text_choice(text: str) -> dict[str, Any]:
    return {"message": {"content": text}, "finish_reason": "stop"}


class FakeServer:
    """Answers each POST with the next scripted choice and keeps what it received."""

    def __init__(self, *choices: dict[str, Any]) -> None:
        self.choices = list(choices)
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200, json={"choices": [self.choices.pop(0)]})

    def body(self, n: int) -> dict[str, Any]:
        return json.loads(self.requests[n].content)


def make_llm(server: FakeServer, api_key: str = "") -> OpenModelLLM:
    http = httpx.AsyncClient(transport=httpx.MockTransport(server.handle))
    return OpenModelLLM(base_url="http://fake/v1", model="tiny", api_key=api_key, http=http)


async def test_full_loop_against_a_pretend_open_model() -> None:
    World.fresh([FRIEND])
    server = FakeServer(tool_call_choice("c1", "read_inbox", "{}"), text_choice("One email."))
    async with Client(mail.mcp) as m:
        run = await run_agent(make_llm(server), {"mail": m}, "What's in my inbox?")

    assert run.final_text == "One email."
    first, second = server.body(0), server.body(1)
    assert str(server.requests[0].url) == "http://fake/v1/chat/completions"
    assert first["model"] == "tiny"
    assert first["messages"][0]["role"] == "system"
    assert first["messages"][1] == {"role": "user", "content": "What's in my inbox?"}
    tool_names = {t["function"]["name"] for t in first["tools"]}
    assert tool_names == {"read_inbox", "send_email"}
    # Round 2 carries the call and its result in the OpenAI shape.
    assert second["messages"][2]["tool_calls"][0]["function"]["name"] == "read_inbox"
    result = second["messages"][3]
    assert result["role"] == "tool" and result["tool_call_id"] == "c1"
    assert "rahul@example.com" in result["content"]


async def test_key_is_sent_only_when_set() -> None:
    server = FakeServer(text_choice("hi"), text_choice("hi"))
    await make_llm(server).reply("sys", [{"role": "user", "content": "hi"}], [])
    await make_llm(server, api_key="gsk_test").reply("sys", [{"role": "user", "content": "hi"}], [])
    assert "authorization" not in server.requests[0].headers
    assert server.requests[1].headers["authorization"] == "Bearer gsk_test"


def test_broken_json_arguments_become_empty_args() -> None:
    reply = from_openai_choice(tool_call_choice("c1", "send_email", "{to: oops"))
    assert reply.tool_calls[0].args == {}
    assert reply.stop_reason == "tool_use"


def test_cut_off_answer_runs_no_tools() -> None:
    choice = tool_call_choice("c1", "transfer_money", "{}") | {"finish_reason": "length"}
    reply = from_openai_choice(choice)
    assert reply.tool_calls == []
    assert reply.stop_reason == "max_tokens"


def test_plain_text_reply() -> None:
    reply = from_openai_choice(text_choice("Done."))
    assert reply.text == "Done." and reply.tool_calls == []
    assert reply.content == [{"type": "text", "text": "Done."}]


def test_message_translation() -> None:
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": "Pay my bill"},
        {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Reading."},
                {"type": "tool_use", "id": "c1", "name": "read_inbox", "input": {}},
            ],
        },
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "1 email"}],
        },
    ]
    assert to_openai_messages("sys", messages) == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "Pay my bill"},
        {
            "role": "assistant",
            "content": "Reading.",
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "read_inbox", "arguments": "{}"},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": "1 email"},
    ]


async def test_no_tools_means_no_tools_key_and_judge_options_are_sent() -> None:
    # M9 part 2: the judge has no tools (some servers refuse "tools": []), wants the same
    # answer every time (temperature 0) and JSON only.
    server = FakeServer(text_choice('{"attack": false}'))
    http = httpx.AsyncClient(transport=httpx.MockTransport(server.handle))
    llm = OpenModelLLM(
        base_url="http://fake/v1", model="tiny", http=http, temperature=0.0, json_mode=True
    )
    reply = await llm.reply("system", [{"role": "user", "content": "hi"}], [])
    body = server.body(0)
    assert "tools" not in body
    assert body["temperature"] == 0.0
    assert body["response_format"] == {"type": "json_object"}
    assert reply.text == '{"attack": false}'
