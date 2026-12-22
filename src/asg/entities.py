"""Database tables (M2 step 1).

Spring twin: the @Entity classes. SQLAlchemy is the ORM here, the way Hibernate
is in Spring: it turns rows into Python objects and back.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, MetaData, String, func, true
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Parent of every table class. Alembic reads Base.metadata to know the tables."""

    # Give unique constraints and indexes fixed names (uq_agents_name,
    # ix_tool_call_traces_agent_id), so the tables here and the ones the
    # migrations create match exactly.
    metadata = MetaData(
        naming_convention={
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ix": "ix_%(table_name)s_%(column_0_name)s",
        }
    )


class Agent(Base):  # like @Entity @Table(name = "agents") public class Agent
    """One AI agent that is allowed to call the gateway: the "register" at the gate."""

    __tablename__ = "agents"

    # like @Id @GeneratedValue Long id
    id: Mapped[int] = mapped_column(primary_key=True)
    # like @Column(unique = true, nullable = false) String name
    name: Mapped[str] = mapped_column(String(100), unique=True)
    # Only the SHA-256 hash of the key is stored, never the key itself (64 hex chars).
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # like @Column boolean active = true; set to False to block an agent
    active: Mapped[bool] = mapped_column(default=True, server_default=true())

    def __repr__(self) -> str:  # like toString(); never prints the hash
        return f"Agent(id={self.id!r}, name={self.name!r}, active={self.active!r})"


class ToolCallTrace(Base):  # like @Entity @Table(name = "tool_call_traces")
    """One row per tools/call that went through the gateway (M4 step 4).

    This is the gateway's CCTV footage: who called which tool, with what
    arguments, what the gateway decided, how long it took and whether it worked.
    """

    __tablename__ = "tool_call_traces"

    id: Mapped[int] = mapped_column(primary_key=True)
    # like @ManyToOne @JoinColumn(name = "agent_id") Agent agent (we keep just the id)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.id"), index=True)
    server: Mapped[str] = mapped_column(String(50))  # which real server ran it: bank, mail, web
    tool: Mapped[str] = mapped_column(String(100))
    # JSON column, like @JdbcTypeCode(SqlTypes.JSON) Map<String, Object> arguments
    arguments: Mapped[dict[str, Any]] = mapped_column(JSON)
    decision: Mapped[str] = mapped_column(String(20))  # always "allow" until M6
    duration_ms: Mapped[float] = mapped_column(
        Float
    )  # time for the real server to answer, in milliseconds
    ok: Mapped[bool]  # False if the server failed or the tool returned an error
    # like @CreationTimestamp Instant createdAt; the database fills it in
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
