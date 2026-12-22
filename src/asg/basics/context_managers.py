"""`with` / `async with` vs try-with-resources (used all over M4).

Java:
    try (var client = HttpClient.newHttpClient()) {
        client.send(...);
    }                       // client.close() runs here, even after an exception

Python:
    with open("x.txt") as f:       # f is closed at the end, even after an exception
        ...
    async with httpx.AsyncClient() as http:   # same, for async resources
        ...

You can write your own with @contextmanager / @asynccontextmanager: the code
before `yield` is "open", the code after it is "close". M4 uses this for
serve_demo_servers() (start 3 servers, stop them after), gateway_client() (open a
connection with the API key, close it after) and FastAPI's lifespan (startup, then
shutdown). Closest Java idea: a class that implements AutoCloseable, written as
one function.
"""

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager


@contextmanager
def opened(log: list[str], name: str) -> Iterator[str]:
    log.append(f"open {name}")  # like the constructor
    try:
        yield name  # the body of the `with` block runs here
    finally:
        log.append(f"close {name}")  # like close(): runs even if the body throws


@asynccontextmanager
async def server_running(log: list[str], port: int) -> AsyncIterator[int]:
    log.append(f"start {port}")
    try:
        yield port
    finally:
        log.append(f"stop {port}")


async def two_servers(log: list[str]) -> None:
    # Several resources in one `async with`, closed in reverse order,
    # like try (var a = ...; var b = ...) in Java.
    async with server_running(log, 9001), server_running(log, 9002):
        log.append("both up")
