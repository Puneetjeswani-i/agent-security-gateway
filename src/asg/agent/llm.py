"""The LLM side of the agent: one small interface, and a real Claude client behind it.

Spring AI twin: the ChatModel interface. Spring AI lets you swap OpenAI for
Anthropic without touching your code; here the agent loop only knows the LLM
Protocol below, so tests can plug in a fake model (fake_llm.py) and the real
run plugs in Claude.

Messages use the Anthropic shape the loop builds up:
    {"role": "user", "content": "Pay my bill"}
    {"role": "assistant", "content": [ ...text / tool_use blocks... ]}
    {"role": "user", "content": [ {"type": "tool_result", ...} ]}
"""

from dataclasses import dataclass, field
from typing import Any, Protocol, cast

from anthropic import AsyncAnthropic

Message = dict[str, Any]  # one chat message (role + content)
ToolSpec = dict[str, Any]  # one tool as the LLM sees it: name, description, input_schema


@dataclass(frozen=True)  # frozen = immutable, like a Java record
class ToolCall:
    """The LLM asking to run one tool, like Spring AI's AssistantMessage.ToolCall."""

    id: str
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class LLMReply:
    """What one LLM call gives back."""

    content: list[Any]  # the blocks to store as the assistant message, kept exactly as sent
    tool_calls: list[ToolCall] = field(default_factory=list)  # empty = "I'm done"
    text: str = ""  # any plain text in the reply
    stop_reason: str = "end_turn"


class LLM(Protocol):
    """Anything with this method counts as an LLM. A Protocol is Python's
    "interface" that you don't have to `implements` by name (duck typing, but checked)."""

    async def reply(
        self, system: str, messages: list[Message], tools: list[ToolSpec]
    ) -> LLMReply: ...


DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicLLM:
    """The real model: Claude through the official Anthropic SDK.

    Credentials come from the environment, never from code: ANTHROPIC_API_KEY,
    or a profile saved by `ant auth login`. Like Spring AI reading
    spring.ai.anthropic.api-key from the environment.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        effort: str = "medium",
        client: AsyncAnthropic | None = None,
    ) -> None:
        self.model = model
        self.effort = effort
        self._client = client or AsyncAnthropic()  # reads the key from the environment

    async def reply(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> LLMReply:
        # One HTTP call to Claude. Like chatClient.prompt()...call(), but ONE round only:
        # the loop in loop.py decides what happens next.
        response = await self._client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            system=system,
            messages=cast(Any, messages),
            tools=cast(Any, tools),
            output_config={"effort": cast(Any, self.effort)},
            # If Claude declines a request for policy reasons, let the API retry it on
            # Anthropic's default fallback model instead of just stopping.
            betas=[FALLBACK_BETA],
            fallbacks="default",
        )
        return to_reply(response.content, response.stop_reason or "end_turn")


def to_reply(content: list[Any], stop_reason: str) -> LLMReply:
    """Turn the SDK's content blocks into an LLMReply. The blocks themselves are kept
    unchanged, because Claude needs its own earlier blocks (thinking included) sent back."""
    text = "".join(block.text for block in content if block.type == "text")
    calls = [
        ToolCall(id=block.id, name=block.name, args=dict(block.input))
        for block in content
        if block.type == "tool_use"
    ]
    if stop_reason in ("refusal", "max_tokens"):
        calls = []  # a refused or cut-off reply: run no tools from it
    return LLMReply(content=list(content), tool_calls=calls, text=text, stop_reason=stop_reason)
