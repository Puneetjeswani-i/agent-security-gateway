from asg.basics.type_hints import find_tool, is_allowed, total_cost


def test_find_tool_returns_none_when_missing() -> None:
    assert find_tool({"search": "v1"}, "search") == "v1"
    assert find_tool({}, "search") is None


def test_total_cost_and_allowlist() -> None:
    assert total_cost([1.5, 2.5]) == 4.0
    assert is_allowed("search", {"search"})
    assert not is_allowed("shell.exec", {"search"})
