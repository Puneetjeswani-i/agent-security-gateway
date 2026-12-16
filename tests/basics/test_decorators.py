import pytest

from asg.basics.decorators import audit, require_role

LOG: list[str] = []


@audit(LOG)
def read_file(path: str) -> str:
    return f"read {path}"


@require_role("admin")
def delete_file(user_roles: set[str], path: str) -> str:
    return f"deleted {path}"


def test_audit_wraps_call() -> None:
    LOG.clear()
    assert read_file("a.txt") == "read a.txt"
    assert LOG == ["call read_file", "done read_file"]
    assert read_file.__name__ == "read_file"  # functools.wraps kept the name


def test_require_role() -> None:
    assert delete_file({"admin"}, "a.txt") == "deleted a.txt"
    with pytest.raises(PermissionError):
        delete_file({"viewer"}, "a.txt")
