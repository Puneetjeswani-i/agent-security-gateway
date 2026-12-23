import pytest

from asg.basics.match_statement import http_status, size
from asg.models import Decision


@pytest.mark.parametrize(
    ("amount", "expected"),
    [(9000, "big"), (1200, "small"), (5000.0, "small"), ("50,000", "text"), (True, "unknown")],
)
def test_size(amount: object, expected: str) -> None:
    assert size(amount) == expected


def test_enum_cases() -> None:
    assert http_status(Decision.ALLOW) == 200
    assert http_status(Decision.DENY) == 403
    assert http_status(Decision.NEEDS_APPROVAL) == 403
