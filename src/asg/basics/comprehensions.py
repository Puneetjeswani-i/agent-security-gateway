"""Comprehensions: most Java Stream pipelines become one readable line.

Java: calls.stream().filter(c -> c.risky()).map(c -> c.tool()).collect(toList())
Python: [c.tool for c in calls if c.risky]
"""

from collections import Counter
from collections.abc import Iterator

RISKY_TOOLS = {"shell.exec", "fs.delete", "http.post"}


def risky_calls(tools: list[str]) -> list[str]:
    return [t for t in tools if t in RISKY_TOOLS]  # filter + map -> list


def unique_tools(tools: list[str]) -> set[str]:
    return {t.lower() for t in tools}  # set comprehension, like Collectors.toSet()


def tool_lengths(tools: list[str]) -> dict[str, int]:
    return {t: len(t) for t in tools}  # dict comprehension, like Collectors.toMap()


def calls_per_tool(tools: list[str]) -> dict[str, int]:
    # Counter is groupingBy(identity(), counting()) in one call.
    return dict(Counter(tools))


def lazy_upper(tools: list[str]) -> Iterator[str]:
    # Round brackets make a generator: lazy, like a Stream that has not been collected yet.
    return (t.upper() for t in tools)
