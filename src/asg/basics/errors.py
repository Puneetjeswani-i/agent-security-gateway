"""Exceptions: there are no checked exceptions, so nothing forces callers to catch.

Java: `class PolicyViolation extends RuntimeException`
Python: subclass Exception. Build your own small hierarchy, like you would in Spring.
"""


class GatewayError(Exception):
    """Base class for every error the gateway raises on purpose."""


class PolicyViolationError(GatewayError):
    def __init__(self, tool: str, reason: str) -> None:
        super().__init__(f"tool '{tool}' blocked: {reason}")
        self.tool = tool
        self.reason = reason


def check_tool(tool: str, blocked: set[str]) -> None:
    if tool in blocked:
        raise PolicyViolationError(tool, "on the blocklist")


def safe_check(tool: str, blocked: set[str]) -> str:
    # try/except/else/finally is try/catch/finally plus an `else` that runs only on success.
    try:
        check_tool(tool, blocked)
    except PolicyViolationError as exc:
        return f"denied ({exc.reason})"
    else:
        return "allowed"


def parse_port(raw: str) -> int:
    # `raise ... from exc` keeps the original cause, like `new X(msg, cause)` in Java.
    try:
        return int(raw)
    except ValueError as exc:
        raise GatewayError(f"bad port: {raw!r}") from exc
