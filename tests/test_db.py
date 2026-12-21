"""Tests for the agents table, the migration and registering an agent (M2 steps 1-4)."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from asg.entities import Agent
from asg.keys import hash_key
from asg.register_agent import register_agent

ROOT = Path(__file__).resolve().parent.parent


async def test_register_agent_stores_only_the_hash(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker() as session:
        key = await register_agent(session, "bank-bot")
        agent = await session.scalar(select(Agent).where(Agent.name == "bank-bot"))
    assert agent is not None
    assert agent.active is True  # new agents start active
    assert agent.api_key_hash == hash_key(key)
    assert key not in agent.api_key_hash


async def test_agent_names_are_unique(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    async with sessionmaker() as session:
        session.add(Agent(name="test-bot", api_key_hash=hash_key("asg_other")))
        with pytest.raises(IntegrityError):  # like DataIntegrityViolationException
            await session.commit()


def test_migration_upgrade_and_downgrade(tmp_path: Path) -> None:
    """Run 0001 on a fresh SQLite file, check the table, then undo it."""
    db_file = tmp_path / "migrate.db"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_file}")

    command.upgrade(cfg, "head")  # like flyway migrate
    engine = create_engine(f"sqlite:///{db_file}")
    columns = {c["name"] for c in inspect(engine).get_columns("agents")}
    assert columns == {"id", "name", "api_key_hash", "active"}

    command.downgrade(cfg, "base")  # undo everything
    assert "agents" not in inspect(engine).get_table_names()
    engine.dispose()


def test_migration_matches_the_entity(tmp_path: Path) -> None:
    """After the migration, autogenerate should find nothing new to add."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from asg.entities import Base

    db_file = tmp_path / "compare.db"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_file}")
    command.upgrade(cfg, "head")

    engine = create_engine(f"sqlite:///{db_file}")
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    engine.dispose()
    assert diff == []
