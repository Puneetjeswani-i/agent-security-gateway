import pytest

from asg.basics.errors import GatewayError, PolicyViolationError, parse_port, safe_check


def test_safe_check() -> None:
    assert safe_check("fs.read", {"shell.exec"}) == "allowed"
    assert safe_check("shell.exec", {"shell.exec"}) == "denied (on the blocklist)"


def test_violation_is_a_gateway_error() -> None:
    assert issubclass(PolicyViolationError, GatewayError)


def test_raise_from_keeps_cause() -> None:
    with pytest.raises(GatewayError) as info:
        parse_port("abc")
    assert isinstance(info.value.__cause__, ValueError)
    assert parse_port("8080") == 8080
