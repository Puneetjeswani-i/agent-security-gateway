"""Database tables (M2 step 1).

Spring twin: the @Entity classes. SQLAlchemy is the ORM here, the way Hibernate
is in Spring: it turns rows into Python objects and back.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, MetaData, String, Text, func, true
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
    decision: Mapped[str] = mapped_column(String(20))  # allow, deny or needs_approval
    duration_ms: Mapped[float] = mapped_column(
        Float
    )  # time for the real server to answer, in milliseconds
    ok: Mapped[bool]  # False if the server failed or the tool returned an error
    # M6 part 2: why a call was stopped: "quarantined", "policy", "rate_limited",
    # "daily_limit" or "limits_unavailable". None when it was allowed.
    # M7 adds "denied_by_human", "approval_timeout", "approval_unavailable", and
    # "approved_by_human" on a call that ran because a person said yes.
    # M9 adds "injection_removed": the tool ran, but its result looked like a prompt
    # injection, so the agent got a short note instead.
    reason: Mapped[str | None] = mapped_column(String(30), default=None)
    # M9: what the injection check said about the tool's result. Which tier answered
    # ("rules", "classifier", "judge" or "error") and the attack score, 0.0 to 1.0.
    # None when nothing was checked (a refused call, or no text came back).
    injection_tier: Mapped[str | None] = mapped_column(String(20), default=None)
    injection_score: Mapped[float | None] = mapped_column(Float, default=None)
    # like @CreationTimestamp Instant createdAt; the database fills it in
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class ToolPin(Base):  # like @Entity @Table(name = "tool_pins")
    """One row per tool the gateway has seen: its "seal" (M5 step 2).

    The fingerprint is the SHA-256 of the tool's name, description and inputs, taken
    when the tool was approved. If a server later sends a different description (a
    "rug pull"), the fingerprints no longer match and the tool goes to quarantine.

    Like package-lock.json's "integrity" field, but for tools instead of packages.
    """

    __tablename__ = "tool_pins"

    # like @Id String toolName: tool names are unique across servers (the phone book checks)
    tool_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))  # 64 hex chars of SHA-256
    # The full approved tool (name, description, inputSchema), so an admin can read
    # what was approved. The hash only says "something changed", not what.
    definition: Mapped[dict[str, Any]] = mapped_column(JSON)
    # What the server sends now, if it differs from `definition` (else None).
    # Approving a tool makes this the new `definition`.
    latest_definition: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    status: Mapped[str] = mapped_column(String(20))  # "approved" or "quarantined"
    # Why it is quarantined: "new tool", "changed" or "suspicious words". None if approved.
    reason: Mapped[str | None] = mapped_column(String(50), default=None)
    # like @UpdateTimestamp Instant updatedAt
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Approval(Base):  # like @Entity @Table(name = "approvals")
    """One "ask a person first" ticket (M7 step 2): the token number at the counter.

    A tools/call that a rule marks needs_approval gets a row here with status "pending".
    An admin answers it (approved / denied), or the wait runs out (expired). The status
    only ever moves away from "pending" once: every change is
    UPDATE ... WHERE status = 'pending', so the first answer wins and later ones get 409.
    """

    __tablename__ = "approvals"

    # A random UUID as text, like @Id String id = UUID.randomUUID().toString().
    # Random, so nobody can guess the next ticket's id.
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.id"), index=True)
    server: Mapped[str] = mapped_column(String(50))
    tool: Mapped[str] = mapped_column(String(100))
    arguments: Mapped[dict[str, Any]] = mapped_column(JSON)
    # "pending", "approved", "denied" or "expired"
    status: Mapped[str] = mapped_column(String(20), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # When a person answered or the wait ran out. None while pending.
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class AuditEntry(Base):  # like @Entity @Table(name = "audit_log")
    """One line of the tamper-evident audit log (M10): a coach in the train.

    Every saved trace also adds one line here. Each line stores the fingerprint of the
    line before it (prev_hash) and its own fingerprint (hash), made from prev_hash plus
    all of its own fields. So the lines are hooked together: change or delete any old
    line and the hooks after it stop matching. `uv run asg verify` walks the hooks.

    Only ever INSERT here, never UPDATE or DELETE (like an append-only ledger table).
    """

    __tablename__ = "audit_log"

    # 1, 2, 3, ... with no gaps. We pick the number ourselves (no auto-increment), and
    # because it is the primary key, two lines can never share a number: if two callers
    # race for line 8, the database lets one in and refuses the other (it then retries).
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    # The time as ISO text in UTC ("2026-12-30T11:05:00.123456+00:00"), not a DateTime
    # column, so the exact characters that went into the hash come back out unchanged.
    at: Mapped[str] = mapped_column(String(40))
    trace_id: Mapped[int | None] = mapped_column(default=None)  # the tool_call_traces row
    agent: Mapped[str] = mapped_column(String(100))  # agent name
    server: Mapped[str] = mapped_column(String(50))
    tool: Mapped[str] = mapped_column(String(100))
    decision: Mapped[str] = mapped_column(String(20))  # allow, deny or needs_approval
    reason: Mapped[str | None] = mapped_column(String(30), default=None)
    ok: Mapped[bool]
    # The arguments with secrets swapped for [REDACTED:kind] (M8's redact), as sorted
    # JSON text, cut to a few hundred characters. Never a card number or a key.
    args_summary: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))  # 64 zeros for line 1 (genesis)
    hash: Mapped[str] = mapped_column(String(64))  # SHA-256 of prev_hash + this line
