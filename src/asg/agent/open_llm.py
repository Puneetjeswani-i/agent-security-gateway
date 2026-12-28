"""A second real LLM: any open model served with the OpenAI-style chat API.

Why: new Claude models are trained to ignore orders hidden in emails, so the
attack rarely works on them. A small open model (Llama, Qwen) falls for it far
more often, which makes the before/after gateway demo show a real drop.

Two free ways to run one:
    Ollama on your laptop  base_url http://localhost:11434/v1   no key
    Groq in the cloud      base_url https://api.groq.com/openai/v1   free key

Spring AI twin: OpenAiChatModel with spring.ai.openai.base-url pointed at
Ollama or Groq. Same ChatModel interface, different server; here that interface
is the LLM Protocol, so the agent loop doesn't change at all.

The loop keeps messages in the Anthropic shape, so this class translates
both ways on every call (like a small adapter / mapper class in Java).
"""

import json
from typing import Any

import httpx

from asg.agent.llm import LLMReply, Message, ToolCall, ToolSpec

OLLAMA_URL = "http://localhost:11434/v1"
DEFAULT_OPEN_MODEL = "llama3.1:8b"


class OpenModelLLM:
    def __init__(
        self,
        base_url: str = OLLAMA_URL,
        model: str = DEFAULT_OPEN_MODEL,
        api_key: str = "",
        http: httpx.AsyncClient | None = None,
        *,
        temperature: float | None = None,  # M9 part 2: the judge asks for 0 (same answer each time)
        json_mode: bool = False,  # M9 part 2: ask the server for a JSON-only answer
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self.temperature = temperature
        self.json_mode = json_mode
        # Local models can be slow on a laptop, so wait up to 3 minutes per answer.
        self._http = http or httpx.AsyncClient(timeout=180)

    async def reply(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> LLMReply:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": to_openai_messages(system, messages),
        }
        if tools:  # some servers refuse an empty tools list, so leave it out (the judge has none)
            body["tools"] = [to_openai_tool(t) for t in tools]
        if self.temperature is not None:
            body["temperature"] = self.temperature
        if self.json_mode:  # Ollama and Groq both understand this
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        # One POST, like restClient.post().uri("/chat/completions").body(body).retrieve()
        response = await self._http.post(
            f"{self.base_url}/chat/completions", json=body, headers=headers
        )
        response.raise_for_status()  # 4xx/5xx -> exception, like RestClientException
        choice = response.json()["choices"][0]
        return from_openai_choice(choice)


def to_openai_tool(tool: ToolSpec) -> dict[str, Any]:
    """Anthropic tool {name, description, input_schema} -> OpenAI {type: function, ...}."""
    return {
        "type": "function",
        "function": {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool["input_schema"],
        },
    }


def to_openai_messages(system: str, messages: list[Message]) -> list[dict[str, Any]]:
    """Our message log -> the OpenAI shape.

    Differences: the system prompt is a message of its own; tool calls sit in a
    `tool_calls` list with arguments as a JSON *string*; each tool result is its
    own message with role "tool".
    """
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for message in messages:
        role, content = message["role"], message["content"]
        if isinstance(content, str):
            out.append({"role": role, "content": content})
            continue
        blocks = [b for b in content if isinstance(b, dict)]
        if role == "assistant":
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            calls = [
                {
                    "id": b["id"],
                    "type": "function",
                    "function": {"name": b["name"], "arguments": json.dumps(b["input"])},
                }
                for b in blocks
                if b.get("type") == "tool_use"
            ]
            entry: dict[str, Any] = {"role": "assistant", "content": text or None}
            if calls:
                entry["tool_calls"] = calls
            out.append(entry)
        else:
            for b in blocks:
                if b.get("type") == "tool_result":
                    out.append(
                        {"role": "tool", "tool_call_id": b["tool_use_id"], "content": b["content"]}
                    )
    return out


def from_openai_choice(choice: dict[str, Any]) -> LLMReply:
    """The OpenAI answer -> an LLMReply holding Anthropic-shaped blocks for the log."""
    message = choice.get("message") or {}
    text = message.get("content") or ""
    blocks: list[dict[str, Any]] = [{"type": "text", "text": text}] if text else []
    calls: list[ToolCall] = []
    for raw in message.get("tool_calls") or []:
        function = raw.get("function", {})
        try:
            args = json.loads(function.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {}  # small models sometimes write broken JSON; the tool then reports an error
        if not isinstance(args, dict):
            args = {}
        call = ToolCall(
            id=raw.get("id") or f"call_{len(calls) + 1}", name=function["name"], args=args
        )
        calls.append(call)
        blocks.append({"type": "tool_use", "id": call.id, "name": call.name, "input": call.args})

    finish = choice.get("finish_reason") or "stop"
    stop_reason = {"tool_calls": "tool_use", "length": "max_tokens"}.get(finish, "end_turn")
    if stop_reason == "max_tokens":
        calls = []  # a cut-off answer: run no tools from it (same rule as for Claude)
    return LLMReply(content=blocks, tool_calls=calls, text=text, stop_reason=stop_reason)
