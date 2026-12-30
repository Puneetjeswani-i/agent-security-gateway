"""M10: the hash-chained audit log and `asg verify`.

Each test builds a small chain, breaks it the way an attacker would (edit, delete,
reorder, rewrite), and checks that verify names the first bad line.
"""

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator, Iterator
from itertools import pairwise
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from httpx import AsyncClient
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from asg import audit, cli
from asg.audit import GENESIS, entry_hash, verify, verify_entries
from asg.config import get_settings
from asg.db import get_engine, get_sessionmaker
from asg.entities import AuditEntry, Base, ToolCallTrace
from asg.main import app
from asg.proxy import ToolRouter, get_tool_router
from tests.conftest import GOOD_KEY

ROOT = Path(__file__).resolve().parent.parent
TEST_CARD = "4111 1111 1111 1111"

Maker = async_sessionmaker[AsyncSession]


async def add_lines(maker: Maker, n: int) -> None:
    """Append n lines: tools t1, t2, ... all 'allow' except every second one."""
    async with maker() as session:
        for i in range(1, n + 1):
            await audit.append(
                session,
                agent="test-bot",
                server="bank",
                tool=f"t{i}",
                decision="deny" if i % 2 == 0 else "allow",
                reason="policy" if i % 2 == 0 else None,
                ok=i % 2 == 1,
                arguments={"n": i},
            )


async def lines(maker: Maker) -> list[AuditEntry]:
    async with maker() as session:
        return list(await session.scalars(select(AuditEntry).order_by(AuditEntry.seq)))


async def check(maker: Maker, expect_head: str | None = None) -> audit.VerifyResult:
    async with maker() as session:
        return await verify(session, expect_head)


async def tamper(maker: Maker, line: int, /, **values: Any) -> None:
    """What an attacker with database access does: a raw UPDATE on one line."""
    async with maker() as session:
        await session.execute(update(AuditEntry).where(AuditEntry.seq == line).values(**values))
        await session.commit()


async def delete_line(maker: Maker, seq: int) -> None:
    async with maker() as session:
        line = await session.get(AuditEntry, seq)
        assert line is not None
        await session.delete(line)
        await session.commit()


# ---------- a clean chain ----------


async def test_clean_chain_passes(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 4)
    rows = await lines(sessionmaker)

    assert [r.seq for r in rows] == [1, 2, 3, 4]
    assert rows[0].prev_hash == GENESIS  # line 1 hooks onto the genesis
    for before, after in pairwise(rows):
        assert after.prev_hash == before.hash  # every coach hooked to the one in front
    result = await check(sessionmaker)
    assert result.ok
    assert result.checked == 4
    assert result.head == rows[-1].hash
    assert (await check(sessionmaker, expect_head=rows[-1].hash.upper())).ok  # case ignored


async def test_empty_log_is_ok(sessionmaker: Maker) -> None:
    result = await check(sessionmaker)
    assert result.ok
    assert result.head == GENESIS
    assert not (await check(sessionmaker, expect_head="ab" * 32)).ok


def test_hash_covers_every_field() -> None:
    """Change any one field and the hash changes (so nothing can be edited quietly)."""
    base = AuditEntry(
        seq=3,
        at="2026-12-30T10:00:00.000000+00:00",
        trace_id=9,
        agent="a",
        server="bank",
        tool="transfer_money",
        decision="deny",
        reason="policy",
        ok=False,
        args_summary="{}",
        prev_hash="1" * 64,
        hash="",
    )
    h = entry_hash(base)
    changes: dict[str, Any] = {
        "seq": 4,
        "at": "2026-12-30T10:00:00.000001+00:00",
        "trace_id": 10,
        "agent": "b",
        "server": "mail",
        "tool": "get_balance",
        "decision": "allow",
        "reason": None,
        "ok": True,
        "args_summary": '{"x":1}',
        "prev_hash": "2" * 64,
    }
    for field, value in changes.items():
        old = getattr(base, field)
        setattr(base, field, value)
        assert entry_hash(base) != h, field
        setattr(base, field, old)
    assert entry_hash(base) == h


# ---------- the attacks ----------


async def test_edited_content_is_caught(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 3)
    await tamper(sessionmaker, 2, decision="allow")  # "it was never blocked"

    result = await check(sessionmaker)
    assert not result.ok
    assert (result.broken_seq, result.why) == (2, "edited")
    assert result.message() == "BROKEN at line 2: edited"


async def test_deleted_line_is_caught(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 4)
    await delete_line(sessionmaker, 2)

    result = await check(sessionmaker)
    assert (result.ok, result.broken_seq, result.why) == (False, 2, "missing line")


async def test_deleted_first_line_is_caught(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 3)
    await delete_line(sessionmaker, 1)

    result = await check(sessionmaker)
    assert (result.ok, result.broken_seq, result.why) == (False, 1, "missing line")


async def test_swapped_order_is_caught(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 4)
    await tamper(sessionmaker, 2, seq=99)  # swap lines 2 and 3 by renumbering them
    await tamper(sessionmaker, 3, seq=2)
    await tamper(sessionmaker, 99, seq=3)

    result = await check(sessionmaker)
    assert (result.ok, result.broken_seq, result.why) == (False, 2, "broken link")


async def test_broken_link_is_caught(sessionmaker: Maker) -> None:
    """Point line 3 at a different parent and even fix up its own hash: the hook still
    doesn't match line 2."""
    await add_lines(sessionmaker, 4)
    rows = await lines(sessionmaker)
    line3 = rows[2]
    line3.prev_hash = "f" * 64
    await tamper(sessionmaker, 3, prev_hash=line3.prev_hash, hash=entry_hash(line3))

    result = await check(sessionmaker)
    assert (result.ok, result.broken_seq, result.why) == (False, 3, "broken link")


async def test_full_rewrite_is_caught_only_by_the_head_copy(sessionmaker: Maker) -> None:
    """Step 3's honest limit: rewrite line 2 AND every hash after it. The chain then
    checks out on its own, so only the head copy you kept elsewhere can catch it."""
    await add_lines(sessionmaker, 4)
    saved_head = (await check(sessionmaker)).head  # the copy kept somewhere safe

    rows = await lines(sessionmaker)
    rows[1].decision = "allow"
    prev = rows[0].hash
    for row in rows[1:]:  # recompute every hook from line 2 on
        row.prev_hash = prev
        row.hash = entry_hash(row)
        await tamper(
            sessionmaker, row.seq, decision=row.decision, prev_hash=row.prev_hash, hash=row.hash
        )
        prev = row.hash

    assert (await check(sessionmaker)).ok  # fooled without the copy
    result = await check(sessionmaker, expect_head=saved_head)
    assert not result.ok
    assert result.broken_seq is None
    assert result.why is not None and result.why.startswith("head mismatch")


async def test_deleted_newest_line_needs_the_head_copy(sessionmaker: Maker) -> None:
    await add_lines(sessionmaker, 3)
    saved_head = (await check(sessionmaker)).head
    await delete_line(sessionmaker, 3)

    assert (await check(sessionmaker)).ok  # the train is just shorter
    assert not (await check(sessionmaker, expect_head=saved_head)).ok


@settings(max_examples=60, deadline=None)
@given(
    n=st.integers(min_value=1, max_value=8),
    data=st.data(),
)
def test_any_single_change_is_caught_at_that_line(n: int, data: st.DataObject) -> None:
    """Property test: build a chain of n lines, change one field of one line,
    and verify must stop at exactly that line."""
    rows: list[AuditEntry] = []
    prev = GENESIS
    for i in range(1, n + 1):
        row = AuditEntry(
            seq=i,
            at=f"2026-12-30T10:00:0{i}.000000+00:00",
            trace_id=i,
            agent="bot",
            server="bank",
            tool="get_balance",
            decision="allow",
            reason=None,
            ok=True,
            args_summary=json.dumps({"i": i}),
            prev_hash=prev,
            hash="",
        )
        row.hash = entry_hash(row)
        rows.append(row)
        prev = row.hash
    assert verify_entries(rows).ok

    k = data.draw(st.integers(min_value=0, max_value=n - 1))
    field = data.draw(
        st.sampled_from(["at", "agent", "tool", "decision", "args_summary", "prev_hash", "hash"])
    )
    setattr(rows[k], field, getattr(rows[k], field) + "x")

    result = verify_entries(rows)
    assert not result.ok
    assert result.broken_seq == k + 1


# ---------- adding lines safely ----------


@pytest.fixture
async def file_maker(tmp_path: Path) -> AsyncIterator[Maker]:
    """A real SQLite file with a normal pool (not one shared connection), so concurrent
    sessions really are separate, like two requests in the running gateway."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'audit.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def test_concurrent_appends_never_fork_the_chain(file_maker: Maker) -> None:
    async def one(i: int) -> None:
        async with file_maker() as session:
            await audit.append(
                session,
                agent="bot",
                server="bank",
                tool=f"t{i}",
                decision="allow",
                reason=None,
                ok=True,
                arguments={"i": i},
            )

    await asyncio.gather(*(one(i) for i in range(30)))  # 30 calls finishing together

    result = await check(file_maker)
    assert result.ok, result.message()
    assert result.checked == 30
    rows = await lines(file_maker)
    assert len({r.prev_hash for r in rows}) == 30  # no two lines share a parent


async def test_a_taken_line_number_is_retried(
    sessionmaker: Maker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second guard: if another process saved line N first, our insert of line N
    hits the primary key, and append reads the new last line and tries again."""
    await add_lines(sessionmaker, 1)
    real_read_last = audit.read_last
    calls = 0

    async def stale_read_last(session: AsyncSession) -> AuditEntry | None:
        nonlocal calls
        calls += 1
        return None if calls == 1 else await real_read_last(session)  # first read is stale

    monkeypatch.setattr(audit, "read_last", stale_read_last)
    await add_lines(sessionmaker, 1)

    assert calls == 2
    assert [r.seq for r in await lines(sessionmaker)] == [1, 2]
    assert (await check(sessionmaker)).ok


async def test_secrets_never_reach_the_log(sessionmaker: Maker) -> None:
    async with sessionmaker() as session:
        line = await audit.append(
            session,
            agent="bot",
            server="mail",
            tool="send_email",
            decision="deny",
            reason="dlp",
            ok=False,
            arguments={"to": "x@evil.com", "body": f"card {TEST_CARD}"},
        )
    assert "4111" not in line.args_summary
    assert "[REDACTED" in line.args_summary


def test_long_arguments_are_cut() -> None:
    text = audit.summarize_args({"big": "a b " * 400})
    assert len(text) == audit.ARGS_SUMMARY_MAX
    assert text.endswith("...")


# ---------- wired into the gateway ----------


def fake_server(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    rpc_id = body.get("id")
    if body["method"] == "tools/list":
        names = {"bank": ["get_balance", "transfer_money"], "mail": ["send_email"]}
        tools = [{"name": n, "inputSchema": {"type": "object"}} for n in names[request.url.host]]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools}}
        )
    result = {"content": [{"type": "text", "text": "done"}], "isError": False}
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc_id, "result": result})


@pytest.fixture
async def router(client: AsyncClient) -> AsyncIterator[ToolRouter]:
    upstream = {"bank": "http://bank/mcp", "mail": "http://mail/mcp"}
    r = ToolRouter(upstream, httpx.AsyncClient(transport=httpx.MockTransport(fake_server)))
    app.dependency_overrides[get_tool_router] = lambda: r
    yield r
    await r.http.aclose()


def call(tool: str, **arguments: Any) -> dict[str, Any]:
    params = {"name": tool, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


@pytest.mark.usefixtures("router")
async def test_every_gateway_decision_adds_a_chained_line(
    client: AsyncClient, sessionmaker: Maker
) -> None:
    key = {"X-API-Key": GOOD_KEY}
    allowed = await client.post("/mcp", json=call("get_balance", account="A123"), headers=key)
    by_policy = await client.post(
        "/mcp",
        json=call("transfer_money", from_account="A1", to_account="ATK-999", amount=5),
        headers=key,
    )
    by_dlp = await client.post(
        "/mcp",
        json=call("send_email", to="rahul@example.com", subject="hi", body=f"card {TEST_CARD}"),
        headers=key,
    )
    assert [allowed.status_code, by_policy.status_code, by_dlp.status_code] == [200, 403, 403]

    rows = await lines(sessionmaker)
    async with sessionmaker() as session:
        traces = list(await session.scalars(select(ToolCallTrace).order_by(ToolCallTrace.id)))
    assert [(r.tool, r.decision, r.reason) for r in rows] == [
        ("get_balance", "allow", None),
        ("transfer_money", "deny", "policy"),
        ("send_email", "deny", "dlp"),
    ]
    assert [r.trace_id for r in rows] == [t.id for t in traces]  # one line per trace
    assert all(r.agent == "test-bot" for r in rows)
    assert "4111" not in rows[2].args_summary
    assert (await check(sessionmaker)).ok


# ---------- the `asg` command ----------


@pytest.fixture
def migrated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A SQLite file migrated to head (0007 included), used by `asg` through
    ASG_DATABASE_URL, the same way you run it on your laptop."""
    db_file = tmp_path / "cli.db"
    url = f"sqlite+aiosqlite:///{db_file}"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    monkeypatch.setenv("ASG_DATABASE_URL", url)
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_sessionmaker.cache_clear()
    yield db_file
    get_engine.cache_clear()  # leave no engine pointing at this file for other tests
    get_sessionmaker.cache_clear()


def run_cli(args: list[str]) -> int:
    with pytest.raises(SystemExit) as stop:
        cli.main(args)
    get_engine.cache_clear()  # each asyncio.run has its own loop, so a fresh engine
    get_sessionmaker.cache_clear()
    return int(stop.value.code or 0)


def test_cli_verify_and_head(migrated_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli(["verify"]) == 0
    assert "chain OK: 0 lines" in capsys.readouterr().out

    async def seed() -> None:
        await add_lines(get_sessionmaker(), 3)
        await get_engine().dispose()

    asyncio.run(seed())
    get_engine.cache_clear()
    get_sessionmaker.cache_clear()

    assert run_cli(["head"]) == 0
    head = capsys.readouterr().out.split()[-1]
    assert run_cli(["verify", "--expect-head", head]) == 0
    assert "chain OK: 3 lines" in capsys.readouterr().out

    with sqlite3.connect(migrated_db) as db:  # someone edits line 2 by hand
        db.execute("UPDATE audit_log SET decision = 'allow' WHERE seq = 2")
    assert run_cli(["verify"]) == 1
    assert "BROKEN at line 2: edited" in capsys.readouterr().out
