"""The `asg` command (M10). Like a Spring Boot CommandLineRunner with two commands.

    uv run asg verify                       # walk the audit log: "chain OK" or "BROKEN at line N"
    uv run asg verify --expect-head <hash>  # also check the last hash against a copy you kept
    uv run asg head                         # print the newest hash, to keep a copy somewhere safe

Exit code 0 means OK, 1 means broken, so a script or a CI job can notice.
It reads the same ASG_DATABASE_URL as the gateway.
"""

import argparse
import asyncio
import sys

from asg import __version__, audit
from asg.db import get_engine, get_sessionmaker


async def _verify(expect_head: str | None) -> int:
    async with get_sessionmaker()() as session:
        result = await audit.verify(session, expect_head)
    await get_engine().dispose()  # close the pool so the program can exit cleanly
    print(result.message())
    return 0 if result.ok else 1


async def _head() -> int:
    async with get_sessionmaker()() as session:
        last = await audit.read_last(session)
    await get_engine().dispose()
    if last is None:
        print(f"empty log, head {audit.GENESIS}")
    else:
        print(f"line {last.seq}, head {last.hash}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="asg", description="Agent Security Gateway tools")
    parser.add_argument("--version", action="version", version=f"asg {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("verify", help="check the hash chain of the audit log")
    check.add_argument(
        "--expect-head",
        metavar="HASH",
        help="the head hash you saved earlier; a different head means history was rewritten",
    )
    commands.add_parser("head", help="print the newest hash of the audit log")

    args = parser.parse_args(argv)
    if args.command == "verify":
        sys.exit(asyncio.run(_verify(args.expect_head)))
    sys.exit(asyncio.run(_head()))


if __name__ == "__main__":
    main()
