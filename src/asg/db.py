"""Database connection and sessions (M2 step 2).

Spring twin:
  engine          = DataSource + HikariCP pool  (the "phone line" to Postgres)
  session         = EntityManager               (one "call" on that line)
  get_session()   = what @Transactional does around each request
"""

from collections.abc import AsyncIterator
from functools import lru_cache

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from asg.config import get_settings


@lru_cache  # one engine (and pool) for the whole app, like one DataSource @Bean
def get_engine() -> AsyncEngine:
    # Made lazily, so importing this file never needs a running database.
    return create_async_engine(get_settings().database_url)


@lru_cache
def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    # A factory that hands out new sessions, like an EntityManagerFactory.
    return async_sessionmaker(get_engine(), expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    """One session per request. Endpoints get it with Depends(get_session).

    `async with` closes the session at the end, like try-with-resources.
    `yield` (not return) hands the session to the endpoint and comes back here
    when the request is done, so the clean-up runs after the endpoint.
    """
    async with get_sessionmaker()() as session:
        yield session
