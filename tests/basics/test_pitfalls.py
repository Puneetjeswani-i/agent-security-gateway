from asg.basics.pitfalls import add_rule_buggy, add_rule_fixed


def test_buggy_default_is_shared_between_calls() -> None:
    first = add_rule_buggy("deny shell")
    second = add_rule_buggy("deny delete")
    assert first is second  # same list object both times: the bug
    assert "deny shell" in second


def test_fixed_default_is_fresh_each_call() -> None:
    assert add_rule_fixed("deny shell") == ["deny shell"]
    assert add_rule_fixed("deny delete") == ["deny delete"]
