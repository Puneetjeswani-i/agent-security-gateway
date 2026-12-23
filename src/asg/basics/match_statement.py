"""`match` vs Java's `switch` (used in policy.py, M6).

Java 21:
    String size(Object amount) {
        return switch (amount) {
            case Integer i when i > 5000 -> "big";
            case Integer i -> "small";
            case String s -> "text";
            default -> "unknown";
        };
    }

Python 3.10+:
    match amount:
        case int() if amount > 5000:   # a type check plus a guard, like `when`
            ...
        case _:                         # `_` is `default`

Three things to know:
  1. No fall-through and no `break`: only the first matching case runs.
  2. `case _:` is the default. Without it, no match simply does nothing (no error).
  3. A bare name in a case CAPTURES the value, it does not compare to a variable:
     `case LIMIT:` would match everything and set LIMIT. Compare with a dotted name
     (`case Decision.DENY:`) or a literal (`case "deny":`) instead.
"""

from asg.models import Decision


def size(amount: object) -> str:
    match amount:
        case bool():  # True is an int in Python, so catch it first
            return "unknown"
        case int() | float() if amount > 5000:  # `|` means "either", like case A, B ->
            return "big"
        case int() | float():
            return "small"
        case str():
            return "text"
        case _:
            return "unknown"


def http_status(decision: Decision) -> int:
    """Match on enum values with dotted names, like `case DENY ->` in Java."""
    match decision:
        case Decision.ALLOW:
            return 200
        case Decision.DENY | Decision.NEEDS_APPROVAL:
            return 403
