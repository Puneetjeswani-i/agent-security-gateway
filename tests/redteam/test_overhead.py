"""Tests for the delay check's maths (M4 step 5)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from mcp import Client

from asg.demo import bank
from asg.redteam.overhead import Overhead, measure, percentile, render

# Lists of 1 to 300 call times, like the 200 timings we really collect.
times = st.lists(st.floats(min_value=0, max_value=10_000), min_size=1, max_size=300)


def test_p50_and_p95_of_1_to_100() -> None:
    values = [float(v) for v in range(100, 0, -1)]  # 100 down to 1, not sorted on purpose
    assert percentile(values, 50) == 50.0  # half the calls took 50 ms or less
    assert percentile(values, 95) == 95.0
    assert percentile(values, 100) == 100.0  # the slowest
    assert percentile(values, 0) == 1.0  # the fastest


def test_p95_of_200_calls_is_the_190th() -> None:
    values = [float(v) for v in range(1, 201)]
    assert percentile(values, 95) == 190.0  # 190 of 200 calls were this fast or faster


def test_one_slow_call_moves_p95_not_p50() -> None:
    # 99 fast calls and one very slow one: the median doesn't notice, p100 does.
    values = [5.0] * 99 + [900.0]
    assert percentile(values, 50) == 5.0
    assert percentile(values, 100) == 900.0


def test_bad_input_is_refused() -> None:
    with pytest.raises(ValueError):
        percentile([], 50)
    with pytest.raises(ValueError):
        percentile([1.0], 101)


@given(times, st.floats(min_value=0, max_value=100))
def test_percentile_is_always_one_of_the_values(values: list[float], p: float) -> None:
    assert percentile(values, p) in values


@given(times)
def test_p50_is_never_above_p95(values: list[float]) -> None:
    assert percentile(values, 50) <= percentile(values, 95)


def test_render_shows_the_added_time() -> None:
    o = Overhead(direct_ms=[2.0] * 10, gateway_ms=[5.0] * 10)
    assert o.row(50) == (2.0, 5.0, 3.0)
    assert "| p95 | 2.0 | 5.0 | 3.0 |" in render(o)


async def test_measure_times_every_call() -> None:
    bank.reset()
    async with Client(bank.mcp) as direct, Client(bank.mcp) as also_direct:
        o = await measure(direct, also_direct, calls=10)
    assert len(o.direct_ms) == len(o.gateway_ms) == 10
    assert all(ms >= 0 for ms in o.direct_ms)
