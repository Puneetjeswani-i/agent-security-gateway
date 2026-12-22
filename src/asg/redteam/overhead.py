"""How much slower does the gateway make a tool call? (M4 step 5)

We call get_balance many times straight to the bank (port 9001), and the same
number of times through the gateway (port 8000), timing each call. Then we compare
p50 and p95:

  p50 (the median): half the calls were faster than this. A normal call.
  p95: 95 of every 100 calls were faster than this. The slow, unlucky calls.

The gateway's cost is "gateway minus direct". We look at p95 and not only the
average, because users notice the slow calls, and an average hides them.

Run it (the gateway must be running, and ASG_GATEWAY_API_KEY set in .env; this
script starts the demo servers on 9001-9003 itself, so stop any you started by hand):
    uv run python -m asg.redteam.overhead --calls 200
"""

import argparse
import asyncio
import math
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from mcp import Client

from asg.agent.gateway import gateway_client
from asg.config import get_settings
from asg.demo.http import DEMO_PORTS, serve_demo_servers

TOOL = "get_balance"
ARGS: dict[str, Any] = {"account": "A123"}
WARM_UP = 5  # first calls open connections and are slow; don't count them


def percentile(values: Sequence[float], p: float) -> float:
    """The value that p% of the values are at or below ("nearest rank" method).

    Java twin:
        List<Double> sorted = values.stream().sorted().toList();
        int rank = (int) Math.ceil(p / 100 * sorted.size());   // 1-based
        return sorted.get(Math.max(rank, 1) - 1);
    """
    if not values:
        raise ValueError("no values")
    if not 0 <= p <= 100:
        raise ValueError("p must be between 0 and 100")
    ordered = sorted(values)
    rank = math.ceil(p / 100 * len(ordered))  # 1 = the fastest call
    return ordered[max(rank, 1) - 1]


@dataclass(frozen=True)
class Overhead:
    direct_ms: list[float]
    gateway_ms: list[float]

    def row(self, p: float) -> tuple[float, float, float]:
        """(direct, via gateway, added by the gateway) at percentile p, in ms."""
        direct, via = percentile(self.direct_ms, p), percentile(self.gateway_ms, p)
        return direct, via, via - direct


async def _timed_call(client: Client) -> float:
    start = time.perf_counter()  # like System.nanoTime()
    result = await client.call_tool(TOOL, ARGS)
    elapsed = (time.perf_counter() - start) * 1000  # seconds -> milliseconds
    if result.is_error:
        raise RuntimeError(f"{TOOL} failed: {result.content}")
    return elapsed


async def measure(direct: Client, via_gateway: Client, calls: int) -> Overhead:
    """Call the tool `calls` times each way, taking turns, so both see the same machine load."""
    for _ in range(WARM_UP):
        await _timed_call(direct)
        await _timed_call(via_gateway)
    direct_ms: list[float] = []
    gateway_ms: list[float] = []
    for _ in range(calls):
        direct_ms.append(await _timed_call(direct))
        gateway_ms.append(await _timed_call(via_gateway))
    return Overhead(direct_ms, gateway_ms)


def render(o: Overhead) -> str:
    lines = [
        f"{len(o.direct_ms)} calls of {TOOL} each way",
        "",
        "| | Direct (ms) | Through gateway (ms) | Added by gateway (ms) |",
        "|---|---|---|---|",
    ]
    for p in (50, 95):
        direct, via, added = o.row(p)
        lines.append(f"| p{p} | {direct:.1f} | {via:.1f} | {added:.1f} |")
    return "\n".join(lines) + "\n"


async def _main(calls: int) -> Overhead:
    settings = get_settings()
    bank_url = f"http://127.0.0.1:{DEMO_PORTS['bank']}/mcp"
    async with (
        serve_demo_servers(),
        Client(bank_url) as direct,
        gateway_client(settings.gateway_url, settings.gateway_api_key) as via,
    ):
        return await measure(direct, via, calls)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Time tool calls direct vs through the gateway.")
    parser.add_argument("--calls", type=int, default=200, help="calls each way")
    args = parser.parse_args(argv)
    try:
        overhead = asyncio.run(_main(args.calls))
    except Exception as exc:
        print(f"The check stopped: {exc}", file=sys.stderr)
        print(
            "Is the gateway running on port 8000, is ASG_GATEWAY_API_KEY in .env, "
            "and are ports 9001-9003 free?",
            file=sys.stderr,
        )
        return 1
    print(render(overhead))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
