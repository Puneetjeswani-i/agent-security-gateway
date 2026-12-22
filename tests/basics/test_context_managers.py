import pytest

from asg.basics.context_managers import opened, two_servers


def test_close_runs_after_the_block() -> None:
    log: list[str] = []
    with opened(log, "db") as name:
        log.append(f"use {name}")
    assert log == ["open db", "use db", "close db"]


def test_close_runs_even_after_an_error() -> None:
    log: list[str] = []
    with pytest.raises(RuntimeError), opened(log, "db"):
        raise RuntimeError("boom")
    assert log == ["open db", "close db"]  # like finally { close(); }


async def test_closed_in_reverse_order() -> None:
    log: list[str] = []
    await two_servers(log)
    assert log == ["start 9001", "start 9002", "both up", "stop 9002", "stop 9001"]
