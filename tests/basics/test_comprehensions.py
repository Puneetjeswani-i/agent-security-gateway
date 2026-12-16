from hypothesis import given
from hypothesis import strategies as st

from asg.basics.comprehensions import (
    calls_per_tool,
    lazy_upper,
    risky_calls,
    tool_lengths,
    unique_tools,
)


def test_comprehensions() -> None:
    tools = ["fs.read", "shell.exec", "FS.READ", "shell.exec"]
    assert risky_calls(tools) == ["shell.exec", "shell.exec"]
    assert unique_tools(tools) == {"fs.read", "shell.exec"}
    assert tool_lengths(["ab"]) == {"ab": 2}
    assert calls_per_tool(tools)["shell.exec"] == 2
    assert list(lazy_upper(["a"])) == ["A"]


# Hypothesis generates hundreds of random inputs and checks a property holds for all.
@given(st.lists(st.text(max_size=20)))
def test_risky_calls_is_a_subset(tools: list[str]) -> None:
    result = risky_calls(tools)
    assert len(result) <= len(tools)
    assert all(t in tools for t in result)


@given(st.lists(st.sampled_from(["a", "b", "c"])))
def test_counts_add_up(tools: list[str]) -> None:
    assert sum(calls_per_tool(tools).values()) == len(tools)
