"""Who is calling? (M2 step 5).

Spring twin: an ApiKeyFilter (a OncePerRequestFilter) that reads X-API-Key,
looks the agent up, and sends 401 if it is missing or wrong. In FastAPI the same
job is a dependency: an endpoint that adds Depends(get_current_agent) only runs
after this function has found the agent. Endpoints that do not ask (like /health)
stay open.
"""

from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from asg.db import get_session
from asg.entities import Agent
from asg.keys import hash_key


async def get_current_agent(
    session: Annotated[AsyncSession, Depends(get_session)],
    # FastAPI turns the name x_api_key into the header "X-API-Key".
    # like request.getHeader("X-API-Key"); None when the header is absent.
    x_api_key: Annotated[str | None, Header()] = None,
) -> Agent:
    if x_api_key is None:
        # like response.sendError(401, "missing key"); return;
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="missing key")

    # like agentRepository.findByApiKeyHash(hash(key))
    agent = await session.scalar(select(Agent).where(Agent.api_key_hash == hash_key(x_api_key)))

    # Same message for "no such key" and "blocked agent", so a caller cannot
    # learn which keys exist.
    if agent is None or not agent.active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid key")
    return agent
