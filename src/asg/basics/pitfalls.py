"""The mutable default argument trap.

Default values are created ONCE, when the function is defined, not on every call.
So a default list is shared by every call, like a hidden `static` field in Java.
ruff rule B006 flags this; it is switched off for this file only, to show the bug.
"""


def add_rule_buggy(rule: str, rules: list[str] = []) -> list[str]:
    rules.append(rule)
    return rules


def add_rule_fixed(rule: str, rules: list[str] | None = None) -> list[str]:
    if rules is None:
        rules = []  # a fresh list on every call
    rules.append(rule)
    return rules
