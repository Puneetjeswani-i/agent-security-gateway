"""Register a new agent and print its key once.

Run it (needs the database running and migrated):
    uv run python -m asg.register_agent bank-bot

Spring twin: a small CommandLineRunner that saves an Agent with a repository.
"""

import asyncio
import sys

from sqlalchemy.ext.asyncio import AsyncSession

from asg.db import get_engine, get_sessionmaker
from asg.entities import Agent
from asg.keys import generate_key, hash_key


async def register_agent(session: AsyncSession, name: str) -> str:
    """Save a new agent and return its real key. Only the hash goes in the database."""
    key = generate_key()
    session.add(Agent(name=name, api_key_hash=hash_key(key)))  # like repository.save(agent)
    await session.commit()
    return key


async def _main(name: str) -> None:
    async with get_sessionmaker()() as session:
        key = await register_agent(session, name)
    await get_engine().dispose()  # close the pool so the program can exit cleanly
    print(f"Agent {name!r} registered. Its key (shown only this once):\n{key}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m asg.register_agent AGENT_NAME")
    asyncio.run(_main(sys.argv[1]))
