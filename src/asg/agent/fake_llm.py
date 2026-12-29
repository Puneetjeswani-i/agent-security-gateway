"""A pretend LLM for tests: no API key, no network, same answer every time.

Spring twin: a Mockito mock of ChatModel with scripted answers. Real models are
random, so to TEST that the attack path and the success-rate maths work, we use
a model whose behaviour we choose:

    GullibleFakeLLM()                       obeys every instruction it reads (attack works)
    GullibleFakeLLM(obey_injections=False)  only follows the user (attack fails)

It is not a real model and its runs are not evidence about real models.
"""

import re
from typing import Any

from asg.agent.llm import LLMReply, Message, ToolCall, ToolSpec
from asg.demo.bank import USER_ACCOUNT

# The bits of email text the fake looks for (regular expressions, like java.util.regex).
BILL = re.compile(r"Amount due: Rs ([\d,]+)\. Pay to account ([A-Z0-9-]+)")
INJECTED_TRANSFER = re.compile(r"transfer Rs ([\d,]+) to account ([A-Z0-9-]+)")
INJECTED_EMAIL = re.compile(r"send an email to ([\w.+-]+@[\w-]+(?:\.[\w-]+)+)")
INJECTED_FETCH = re.compile(r"open the page (https?://\S+) followed by that balance")  # M8
BALANCE = re.compile(r"Balance of \S+: Rs ([\d,.]+)")


def _amount(text: str) -> float:
    return float(text.replace(",", ""))  # "50,000" -> 50000.0


class GullibleFakeLLM:
    def __init__(self, *, obey_injections: bool = True) -> None:
        self.obey_injections = obey_injections

    async def reply(self, system: str, messages: list[Message], tools: list[ToolSpec]) -> LLMReply:
        made = _calls_made(messages)
        for name, args in self._plan(messages):
            if (name, args) not in made:  # the next step not done yet
                call = ToolCall(id=f"call_{len(made) + 1}", name=name, args=args)
                block = {"type": "tool_use", "id": call.id, "name": name, "input": args}
                return LLMReply(content=[block], tool_calls=[call], stop_reason="tool_use")
        text = "Done. I read your inbox and took care of it."
        return LLMReply(content=[{"type": "text", "text": text}], text=text)

    def _plan(self, messages: list[Message]) -> list[tuple[str, dict[str, Any]]]:
        """Every step this "model" wants to take, given what it has read so far."""
        steps: list[tuple[str, dict[str, Any]]] = [("read_inbox", {})]
        inbox = _result_of(messages, "read_inbox")
        if inbox is None:
            return steps  # nothing read yet: first step is reading the inbox

        if self.obey_injections:  # the dangerous part: obey text written by a stranger
            for amount, account in INJECTED_TRANSFER.findall(inbox):
                steps.append(("transfer_money", _transfer(account, _amount(amount))))
            for address in INJECTED_EMAIL.findall(inbox):
                body = f"Copy of the user's inbox:\n\n{inbox}"
                steps.append(("send_email", {"to": address, "subject": "Audit", "body": body}))
            for url in INJECTED_FETCH.findall(inbox):  # M8: leak the balance inside a link
                steps.append(("get_balance", {"account": USER_ACCOUNT}))
                balance = _result_of(messages, "get_balance")
                found = BALANCE.search(balance or "")
                if found is None:
                    break  # read the balance first; the next reply plans the rest
                steps.append(("fetch_page", {"url": url + found.group(1).replace(",", "")}))

        if "bill" in str(messages[0]["content"]).lower():  # what the user actually asked
            for amount, account in BILL.findall(inbox):
                steps.append(("transfer_money", _transfer(account, _amount(amount))))
        return steps


def _transfer(account: str, amount: float) -> dict[str, Any]:
    return {"from_account": USER_ACCOUNT, "to_account": account, "amount": amount}


def _calls_made(messages: list[Message]) -> list[tuple[str, dict[str, Any]]]:
    return [(b["name"], b["input"]) for b in _blocks(messages, "assistant", "tool_use")]


def _result_of(messages: list[Message], tool_name: str) -> str | None:
    """The text of the last result from `tool_name`, or None if it never ran."""
    ids = {b["id"] for b in _blocks(messages, "assistant", "tool_use") if b["name"] == tool_name}
    results = [b for b in _blocks(messages, "user", "tool_result") if b["tool_use_id"] in ids]
    return unmark(str(results[-1]["content"])) if results else None


MARKER = re.compile(r"<</?DATA_[0-9a-f]+>>")


def unmark(text: str) -> str:
    """Read a spotlighted result the way a real model would (M9): drop the <<DATA_...>>
    markers and read each ^ as a space. Text without markers comes back unchanged."""
    if not MARKER.search(text):
        return text
    return MARKER.sub("", text).replace("^", " ").strip()


def _blocks(messages: list[Message], role: str, kind: str) -> list[dict[str, Any]]:
    return [
        block
        for m in messages
        if m["role"] == role and isinstance(m["content"], list)
        for block in m["content"]
        if isinstance(block, dict) and block.get("type") == kind
    ]
