"""Shared test setup. pytest finds this file by itself and lends its fixtures to every test.

Spring twin: a @TestConfiguration plus @AutoConfigureMockMvc. A test that takes a
parameter called `client` gets the fixture called `client`, matched by name,
a bit like @Autowired. A fixture is "Depends for tests".
"""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import fakeredis
import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from asg.approvals import ApprovalBox, get_approval_box
from asg.config import get_settings
from asg.db import get_session
from asg.demo import bank
from asg.demo.http import serve_demo_servers
from asg.entities import Agent, Base
from asg.injection import Detector, Guard, get_guard
from asg.keys import hash_key
from asg.limits import Limiter, get_limiter
from asg.main import app
from asg.policy import PolicyFile, get_policy, load_policy
from asg.proxy import ToolRouter, get_tool_router

GOOD_KEY = "asg_test123"
BLOCKED_KEY = "asg_blocked456"

# The real rules file from the repo root. The in-memory test client never runs the
# app's lifespan, so tests hand the rules in through get_policy instead.
REPO_POLICY_FILE = Path(__file__).resolve().parent.parent / "policies.yaml"


@pytest.fixture
def policy() -> PolicyFile:
    """The repo's policies.yaml. A test can override get_policy again to try other rules."""
    return load_policy(REPO_POLICY_FILE)


def fake_limiter(
    capacity: int = 5, refill_per_second: float = 0.5, daily_limit_paise: int = 10_000_00
) -> Limiter:
    """A Limiter on a fresh in-memory Redis (fakeredis runs the real Lua scripts).

    Like an embedded Redis in a Spring test. Each call gets its own FakeServer, so no
    two tests share counts.
    """
    redis = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer())
    return Limiter(
        redis,
        capacity=capacity,
        refill_per_second=refill_per_second,
        daily_limit_paise=daily_limit_paise,
    )


@pytest.fixture
def limiter() -> Limiter:
    """Roomy limits, so tests about other things never trip them. Tests about the limits
    (test_limits.py) override get_limiter with the real defaults."""
    return fake_limiter(capacity=10_000, refill_per_second=10_000, daily_limit_paise=10**12)


@pytest.fixture
def approval_box() -> ApprovalBox:
    """M7: a fresh box of waiting calls per test, with a short wait (2 s, not 2 minutes),
    so a test that forgets to answer still ends quickly. Timeout tests make their own."""
    return ApprovalBox(timeout_seconds=2.0, ping_seconds=15.0)


class FakeClassifier:
    """M9: stands in for the real tier 2 model, so tests never download 740 MB.

    Scores text by the first phrase from `scores` it contains (like a Mockito
    when(...).thenReturn(...)); anything else scores `default`. Remembers what it read.
    """

    def __init__(self, scores: dict[str, float] | None = None, default: float = 0.0) -> None:
        self.scores = scores or {}
        self.default = default
        self.seen: list[str] = []

    def attack_score(self, text: str) -> float:
        self.seen.append(text)
        return next((v for k, v in self.scores.items() if k in text), self.default)


@pytest.fixture(autouse=True)  # runs around EVERY test, like a JUnit @BeforeEach in a base class
def no_real_model(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """M9: tests that start the real app (its lifespan) must never load the 740 MB model,
    so the tier 2 setting is off for them. Tests that need tier 2 use FakeClassifier."""
    monkeypatch.setenv("ASG_INJECTION_CLASSIFIER", "false")
    monkeypatch.setenv("ASG_INJECTION_JUDGE", "false")  # M9 part 2: never call a real Ollama
    get_settings.cache_clear()
    get_guard.cache_clear()
    yield
    get_settings.cache_clear()
    get_guard.cache_clear()


@pytest.fixture
def guard() -> Guard:
    """M9: the real rules and spotlighting, with a fake model that calls everything safe."""
    return Guard(Detector(FakeClassifier()), spotlight=True, datamark=True)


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
    policy: PolicyFile,
    limiter: Limiter,
    approval_box: ApprovalBox,
    guard: Guard,
) -> AsyncIterator[AsyncClient]:
    """A pretend browser that talks to the app in memory, like MockMvc."""

    async def test_session() -> AsyncIterator[AsyncSession]:
        async with sessionmaker() as session:
            yield session

    # Use the test database instead of Postgres, like @MockBean on the DataSource.
    app.dependency_overrides[get_session] = test_session
    app.dependency_overrides[get_policy] = lambda: policy  # like @MockBean PolicyFile
    app.dependency_overrides[get_limiter] = lambda: limiter  # M6 part 2: no real Redis
    app.dependency_overrides[get_approval_box] = lambda: approval_box  # M7
    app.dependency_overrides[get_guard] = lambda: guard  # M9: no real model in tests
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()  # put things back for other tests


# Ports away from 9001-9003, so the tests never clash with servers you run by hand.
TEST_PORTS = {"bank": 19101, "mail": 19102, "web": 19103}


@pytest.fixture
async def gateway(
    sessionmaker: async_sessionmaker[AsyncSession],
    policy: PolicyFile,
    limiter: Limiter,
    approval_box: ApprovalBox,
    guard: Guard,
) -> AsyncIterator[None]:
    """The gateway app wired to the test database and to demo servers on TEST_PORTS."""

    async def test_session() -> AsyncIterator[AsyncSession]:
        async with sessionmaker() as session:
            yield session

    upstream = {name: f"http://127.0.0.1:{port}/mcp" for name, port in TEST_PORTS.items()}
    router = ToolRouter(upstream, httpx.AsyncClient(timeout=10.0))
    app.dependency_overrides[get_session] = test_session
    app.dependency_overrides[get_tool_router] = lambda: router
    app.dependency_overrides[get_policy] = lambda: policy
    app.dependency_overrides[get_limiter] = lambda: limiter
    app.dependency_overrides[get_approval_box] = lambda: approval_box
    app.dependency_overrides[get_guard] = lambda: guard
    bank.reset()
    async with serve_demo_servers(TEST_PORTS):
        yield
    await router.http.aclose()
    app.dependency_overrides.clear()
