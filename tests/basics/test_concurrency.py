import time

from asg.basics.concurrency import blocking_from_async, call_tools_concurrently, run_in_threads


async def test_gather_runs_concurrently() -> None:
    start = time.perf_counter()
    results = await call_tools_concurrently(["a", "b", "c"], delay=0.2)
    elapsed = time.perf_counter() - start
    assert results == ["a:ok", "b:ok", "c:ok"]
    assert elapsed < 0.5  # three 0.2s waits overlap instead of adding up to 0.6s


def test_threads_overlap_blocking_work() -> None:
    start = time.perf_counter()
    assert run_in_threads(["x", "y"], delay=0.2) == ["x:done", "y:done"]
    assert time.perf_counter() - start < 0.35


async def test_to_thread() -> None:
    assert await blocking_from_async("z", 0.01) == "z:done"
