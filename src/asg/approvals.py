"""Human approval (M7): "ask a person first" as a third answer besides allow and deny.

A rule in policies.yaml can answer needs_approval (for example: a transfer to a known
payee, but over Rs 2,000). M6 refused those calls. Now the gateway parks them and waits
for a person. Four steps:

  1. The decision: policy.py already knows needs_approval, and strictest wins
     (deny > needs_approval > allow), so an attack is still blocked by the rules alone.
     A person is only asked about calls that passed every other rule.
  2. Parking: park() saves a "pending" row (the token number), makes an empty Future
     (the box someone fills later) and waits on it, at most 2 minutes.
     Nobody answers -> the row becomes "expired" and the call is refused (fail closed).
  3. The two buttons: POST /v1/approvals/{id}/approve and /deny, admin key only.
     UPDATE ... WHERE status = 'pending' makes sure only the first answer counts (409 after).
     Then decide() fills the Future, and the parked call wakes up.
  4. The live feed: GET /v1/approvals/stream (Server-Sent Events). Every open admin
     screen gets each new waiting call the moment it is parked, without refreshing.

Spring twin:

    Map<String, CompletableFuture<Boolean>> waiting = new ConcurrentHashMap<>();

    boolean park(ToolCall call) {
        var future = new CompletableFuture<Boolean>();
        waiting.put(id, future);
        try { return future.get(120, SECONDS); }
        catch (TimeoutException e) { return false; }         // fail closed
        finally { waiting.remove(id); }
    }

    void decide(String id, boolean ok) { waiting.get(id).complete(ok); }  // the button

Known limit: `waiting` lives in ONE gateway process's memory. With two copies of the
gateway behind a load balancer, the approve click could reach the copy that does not
hold the Future. The fix would be Redis pub/sub (Redis passes the answer to every copy);
it is not built here. For the same reason a "pending" row whose call is no longer
waiting (the gateway restarted, or the agent hung up) is marked "expired" the next time
an admin lists or answers it.
"""

import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Any, cast
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from asg.config import get_settings
from asg.db import get_session
from asg.entities import Agent, Approval
from asg.pins import require_admin

log = logging.getLogger("asg.approvals")

router = APIRouter(prefix="/v1/approvals")  # like @RequestMapping("/v1/approvals")


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"  # a person said yes: the call goes on to the daily limit and the bank
    DENIED = "denied"  # a person said no: 403, trace reason denied_by_human
    EXPIRED = "expired"  # nobody answered in time: 403, trace reason approval_timeout


class ApprovalOut(BaseModel):
    """One ticket as JSON, for the list, the buttons and the live feed. Like a DTO."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    agent_id: int
    server: str
    tool: str
    arguments: dict[str, Any]
    status: ApprovalStatus
    created_at: datetime
    decided_at: datetime | None


def sse(event: dict[str, Any]) -> str:
    """One Server-Sent Event: a `data:` line, then an empty line that ends the event."""
    return f"data: {json.dumps(event)}\n\n"


async def set_status_if_pending(
    session: AsyncSession, approval_id: str, new: ApprovalStatus
) -> bool:
    """UPDATE approvals SET status = new WHERE id = ? AND status = 'pending'.

    True if this call changed the row (it "won"), False if someone else already decided
    or the wait ran out. The database does the check and the change in one step, so two
    answers at the same moment can never both win. Same idea as M6's Lua script.

    Spring Data twin:
        @Modifying @Query("UPDATE Approval a SET a.status = :new
                           WHERE a.id = :id AND a.status = 'pending'")
        int setStatusIfPending(String id, String new);
    """
    result = await session.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == ApprovalStatus.PENDING)
        .values(status=new.value, decided_at=datetime.now(UTC))
    )
    await session.commit()
    return cast(CursorResult[Any], result).rowcount == 1  # rows changed: 1 = won, 0 = lost


class ApprovalError(Exception):
    """The ticket could not be saved, so nobody can be asked. The proxy refuses the call."""


class ApprovalBox:
    """Everything about waiting calls that lives in memory (steps 2 and 4).

    Spring twin: a @Service with a ConcurrentHashMap<String, CompletableFuture<Boolean>>
    and a CopyOnWriteArrayList<SseEmitter>.
    """

    def __init__(self, *, timeout_seconds: float, ping_seconds: float = 15.0) -> None:
        self.timeout_seconds = timeout_seconds
        self.ping_seconds = ping_seconds
        self.waiting: dict[str, asyncio.Future[bool]] = {}  # ticket id -> the box to fill
        self.pending: dict[str, dict[str, Any]] = {}  # ticket id -> its event, for late screens
        self.screens: set[asyncio.Queue[dict[str, Any]]] = set()  # one queue per open screen

    # ---------- step 2: parking ----------

    async def park(
        self,
        session: AsyncSession,
        *,
        agent: Agent,
        server: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> ApprovalStatus:
        """Save a pending ticket, tell the screens, and wait for a person (or the timeout).

        Returns APPROVED, DENIED or EXPIRED. Never raises for a timeout: the safe answer
        is EXPIRED. Raises ApprovalError only if the ticket could not even be saved.
        """
        approval = Approval(
            id=str(uuid4()),  # the token number, like UUID.randomUUID().toString()
            agent_id=agent.id,
            server=server,
            tool=tool,
            arguments=arguments,
            status=ApprovalStatus.PENDING.value,
            created_at=datetime.now(UTC),
            decided_at=None,
        )
        # The empty box, remembered by id BEFORE the row exists, so even a click that
        # comes the instant the row is saved finds something to fill.
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self.waiting[approval.id] = future
        try:
            try:
                session.add(approval)
                await session.commit()  # record in the database
            except Exception as exc:  # no ticket, nobody to ask: refuse (fail closed)
                await session.rollback()
                raise ApprovalError(f"could not save the approval ticket: {exc}") from exc

            event = ApprovalOut.model_validate(approval).model_dump(mode="json")
            self.pending[approval.id] = event
            self.publish(event)  # step 4: every open screen sees it now
            log.warning(
                "agent %s: %s waits for a person (ticket %s)", agent.name, tool, approval.id
            )

            try:
                approved = await asyncio.wait_for(future, timeout=self.timeout_seconds)
            except TimeoutError:
                return await self._expire(session, approval.id, event)
            # The approve/deny endpoint already wrote the row before filling the box.
            return ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED
        finally:
            self.waiting.pop(approval.id, None)  # clean up, whatever happened
            self.pending.pop(approval.id, None)

    async def _expire(
        self, session: AsyncSession, approval_id: str, event: dict[str, Any]
    ) -> ApprovalStatus:
        """The 2 minutes ran out. Mark the ticket expired, unless a person beat us to it."""
        if await set_status_if_pending(session, approval_id, ApprovalStatus.EXPIRED):
            log.warning("ticket %s: nobody answered in time, refused", approval_id)
            self.publish({**event, "status": ApprovalStatus.EXPIRED.value})
            return ApprovalStatus.EXPIRED
        # Someone answered in the very last moment (the row changed after our wait
        # ended). The database has the final word, so screens and the call agree.
        row = await session.get(Approval, approval_id, populate_existing=True)
        return ApprovalStatus(row.status) if row is not None else ApprovalStatus.EXPIRED

    # ---------- step 3: filling the box ----------

    def is_waiting(self, approval_id: str) -> bool:
        future = self.waiting.get(approval_id)
        return future is not None and not future.done()

    def decide(self, approval_id: str, approved: bool) -> bool:
        """Fill the box, which wakes park(). False if nobody is waiting any more.

        `not future.done()`: filling a box twice raises InvalidStateError in Python
        (Java's complete() would just return false), so we check first.
        """
        future = self.waiting.get(approval_id)
        if future is None or future.done():
            return False
        future.set_result(approved)
        return True

    # ---------- step 4: the live feed ----------

    def publish(self, event: dict[str, Any]) -> None:
        """Hand the event to every open screen. Like emitter.send(...) in a loop."""
        for queue in list(self.screens):
            queue.put_nowait(event)

    async def events(self) -> AsyncGenerator[str]:
        """What one screen receives, as Server-Sent Events text, until it disconnects.

        `yield` makes this a generator: each yield sends one piece and pauses here.
        Spring twin: the SseEmitter that stream() returns, plus the publish() loop.
        """
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        # Join the list first, then copy what is already waiting. No `await` between the
        # two lines, so no event can slip in between and be missed (or sent twice).
        self.screens.add(queue)
        try:
            for event in list(self.pending.values()):  # a screen opened late still sees them
                yield sse(event)
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=self.ping_seconds)
                except TimeoutError:
                    yield ": ping\n\n"  # a comment line: browsers ignore it, proxies see traffic
                    continue
                yield sse(event)
        finally:
            self.screens.discard(queue)  # the screen closed: forget it


@lru_cache  # one box for the whole app, like a singleton @Bean
def get_approval_box() -> ApprovalBox:
    settings = get_settings()
    return ApprovalBox(
        timeout_seconds=settings.approval_timeout_seconds,
        ping_seconds=settings.approval_ping_seconds,
    )


async def expire_stale(session: AsyncSession, box: ApprovalBox) -> int:
    """Mark "pending" rows whose call is no longer waiting in THIS process as expired.

    That happens after a restart (the Futures were in memory) or if an agent hung up.
    Returns how many rows changed.
    """
    live = [i for i in box.waiting if box.is_waiting(i)]
    stmt = update(Approval).where(Approval.status == ApprovalStatus.PENDING)
    if live:
        stmt = stmt.where(Approval.id.not_in(live))
    result = await session.execute(
        stmt.values(status=ApprovalStatus.EXPIRED.value, decided_at=datetime.now(UTC))
    )
    await session.commit()
    return cast(CursorResult[Any], result).rowcount


# ---------- step 3 and 4: the admin endpoints ----------

Box = Annotated[ApprovalBox, Depends(get_approval_box)]
Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("", dependencies=[Depends(require_admin)])
async def list_approvals(
    session: Session,
    box: Box,
    status_filter: Annotated[ApprovalStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ApprovalOut]:
    """Tickets, newest first. GET /v1/approvals?status=pending shows what waits now."""
    await expire_stale(session, box)
    query = select(Approval).order_by(Approval.created_at.desc()).limit(limit)
    if status_filter is not None:
        query = query.where(Approval.status == status_filter.value)
    rows = await session.scalars(query)
    return [ApprovalOut.model_validate(r) for r in rows]


async def answer(
    session: AsyncSession, box: ApprovalBox, approval_id: str, ok: bool
) -> ApprovalOut:
    """Both buttons: check the ticket, mark it in the database, then wake the waiting call."""
    row = await session.get(Approval, approval_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=f"no approval {approval_id}")
    if row.status == ApprovalStatus.PENDING and not box.is_waiting(approval_id):
        # Pending in the table, but no call waits for it here (restart, or the agent left).
        await set_status_if_pending(session, approval_id, ApprovalStatus.EXPIRED)
        raise HTTPException(status.HTTP_409_CONFLICT, detail="already decided or expired")

    new = ApprovalStatus.APPROVED if ok else ApprovalStatus.DENIED
    if not await set_status_if_pending(session, approval_id, new):  # first answer wins
        raise HTTPException(status.HTTP_409_CONFLICT, detail="already decided or expired")
    box.decide(approval_id, ok)  # fill the box -> park() wakes up
    await session.refresh(row)  # read the row as the UPDATE left it
    out = ApprovalOut.model_validate(row)
    box.publish(out.model_dump(mode="json"))  # screens see it is answered
    log.info("admin %s ticket %s", new.value, approval_id)
    return out


@router.post("/{approval_id}/approve", dependencies=[Depends(require_admin)])
async def approve(approval_id: str, session: Session, box: Box) -> ApprovalOut:
    return await answer(session, box, approval_id, True)


@router.post("/{approval_id}/deny", dependencies=[Depends(require_admin)])
async def deny(approval_id: str, session: Session, box: Box) -> ApprovalOut:
    return await answer(session, box, approval_id, False)


@router.get("/stream", dependencies=[Depends(require_admin)])
async def stream(box: Box) -> StreamingResponse:
    """The live feed. Try it: curl -N -H "X-Admin-Key: ..." http://localhost:8000/v1/approvals/stream

    StreamingResponse keeps the connection open and writes whatever events() yields,
    like returning an SseEmitter from a Spring controller.
    """
    return StreamingResponse(
        box.events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},  # don't hold events
    )
