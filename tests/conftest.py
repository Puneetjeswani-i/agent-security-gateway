"""Shared test setup. pytest finds this file by itself and lends its fixtures to every test.

Spring twin: a @TestConfiguration plus @AutoConfigureMockMvc. A test that takes a
parameter called `client` gets the fixture called `client`, matched by name,
a bit like @Autowired. A fixture is "Depends for tests".
"""

from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from asg.db import get_session
from asg.entities import Agent, Base
from asg.keys import hash_key
from asg.main import app

GOOD_KEY = "asg_test123"
BLOCKED_KEY = "asg_blocked456"


@pytest.fixture
async def sessionmaker() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A throwaway database in memory (SQLite), like @DataJpaTest with H2.

    StaticPool keeps one connection open, so every session sees the same
    in-memory database. It disappears when the test ends.
    """
    engine = create_async_engine(
        "sqlite+aiosqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)  # like ddl-auto=create-drop

    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as session:  # seed two agents
        session.add(Agent(name="test-bot", api_key_hash=hash_key(GOOD_KEY)))
        session.add(Agent(name="blocked-bot", api_key_hash=hash_key(BLOCKED_KEY), active=False))
        await session.commit()

    yield maker
    await engine.dispose()


@pytest.fixture
async def client(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncClient]:
    """A pretend browser that talks to the app in memory, like MockMvc."""

    async def test_session() -> AsyncIterator[AsyncSession]:
        async with sessionmaker() as session:
            yield session

    # Use the test database instead of Postgres, like @MockBean on the DataSource.
    app.dependency_overrides[get_session] = test_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()  # put things back for other tests
