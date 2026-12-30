"""Tracing: save every tool call, and show the latest ones (M4 step 4).

Spring twin: a TraceService (save) plus a small @RestController (GET /v1/traces).

M10: every saved trace also adds one line to the hash-chained audit log (audit.py),
so all the decisions from M5 to M9 land in the log without touching those milestones.
"""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from asg import audit
from asg.auth import get_current_agent
from asg.db import get_session
from asg.entities import Agent, ToolCallTrace
from asg.injection import Verdict
from asg.models import Decision

router = APIRouter()  # like a second @RestController class


async def save_trace(
    session: AsyncSession,
    *,  # everything after * must be passed by name, so nobody mixes up the arguments
    agent: Agent,
    server: str,
    tool: str,
    arguments: dict[str, Any],
    decision: Decision,
    duration_ms: float,
    ok: bool,
    reason: str | None = None,  # M6 part 2: why it was stopped, if it was
    injection: Verdict | None = None,  # M9: what the injection check said about the result
) -> ToolCallTrace:
    """Write one trace row, then its audit line. Like traceRepository.save(...) then
    auditService.append(...)."""
    trace = ToolCallTrace(
        agent_id=agent.id,
        server=server,
        tool=tool,
        arguments=arguments,
        decision=decision.value,
        duration_ms=duration_ms,
        ok=ok,
        reason=reason,
        injection_tier=injection.tier.value if injection else None,
        injection_score=injection.score if injection else None,
    )
    session.add(trace)
    await session.commit()
    # M10: one chained audit line per trace, with the arguments redacted (M8).
    await audit.append(
        session,
        agent=agent.name,
        server=server,
        tool=tool,
        decision=decision.value,
        reason=reason,
        ok=ok,
        arguments=arguments,
        trace_id=trace.id,
    )
    return trace


class TraceOut(BaseModel):
    """One trace as JSON. from_attributes lets Pydantic read the entity's fields,
    like a MapStruct mapper from entity to DTO."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    agent_id: int
    server: str
    tool: str
    arguments: dict[str, Any]
    decision: Decision
    duration_ms: float
    ok: bool
    reason: str | None
    injection_tier: str | None
    injection_score: float | None
    created_at: datetime


@router.get("/v1/traces")  # like @GetMapping("/v1/traces")
async def latest_traces(
    agent: Annotated[Agent, Depends(get_current_agent)],  # 401 without a valid key
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,  # like @RequestParam(defaultValue = "50")
) -> list[TraceOut]:
    """The calling agent's latest tool calls, newest first.

    An agent only sees its own calls. (A view of every agent is for a later admin page.)
    """
    rows = await session.scalars(
        select(ToolCallTrace)
        .where(ToolCallTrace.agent_id == agent.id)
        .order_by(ToolCallTrace.id.desc())  # id grows with time, and never ties
        .limit(limit)
    )
    return [TraceOut.model_validate(r) for r in rows]
