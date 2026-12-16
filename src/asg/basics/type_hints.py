"""Type hints: Python's types are checked by a tool (pyright), not by the runtime.

Java: `public static Optional<String> findTool(Map<String, String> tools, String name)`
Python: the same signature, but the hints are only read by pyright and your editor.
Run `uv run pyright` to get the "compile error" Java would give you.
"""

from collections.abc import Iterable, Mapping


def find_tool(tools: Mapping[str, str], name: str) -> str | None:
    """`str | None` is Python's Optional<String>. Callers must handle None."""
    return tools.get(name)


def total_cost(costs: Iterable[float]) -> float:
    # Use abstract types (Iterable, Mapping) for inputs, like coding to interfaces in Java.
    return sum(costs)


# A type alias, like a small typedef. The `type` keyword is Python 3.12+.
type ToolName = str


def is_allowed(tool: ToolName, allowlist: set[ToolName]) -> bool:
    return tool in allowlist
