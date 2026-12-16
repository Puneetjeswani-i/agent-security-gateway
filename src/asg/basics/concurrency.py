"""async/await vs threads.

Java (Spring MVC): one thread per request; blocking I/O just blocks that thread.
Python (FastAPI): one event loop; `await` hands control back while waiting on I/O,
so thousands of requests share one thread. Closest Java idea: CompletableFuture / WebFlux.

Golden rule: never call blocking code (time.sleep, requests.get) inside `async def`.
It freezes the whole loop. Use the async version, or push it to a thread.
"""

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor


async def fake_tool_call(name: str, delay: float) -> str:
    await asyncio.sleep(delay)  # non-blocking wait, like an HTTP call to an MCP server
    return f"{name}:ok"


async def call_tools_concurrently(names: list[str], delay: float) -> list[str]:
    # asyncio.gather is CompletableFuture.allOf(...).join() for coroutines.
    return await asyncio.gather(*(fake_tool_call(n, delay) for n in names))


def blocking_work(name: str, delay: float) -> str:
    time.sleep(delay)  # blocking: fine in a thread, bad inside async def
    return f"{name}:done"


def run_in_threads(names: list[str], delay: float) -> list[str]:
    # ExecutorService equivalent. Good for blocking libraries; CPU work is still
    # limited by the GIL, so use processes for heavy CPU tasks.
    with ThreadPoolExecutor(max_workers=len(names) or 1) as pool:
        return list(pool.map(lambda n: blocking_work(n, delay), names))


async def blocking_from_async(name: str, delay: float) -> str:
    # The safe way to call blocking code from async code.
    return await asyncio.to_thread(blocking_work, name, delay)
