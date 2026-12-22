"""Create the tool_call_traces table (M4).

Spring twin: a Flyway file like V2__create_tool_call_traces.sql.

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"  # runs after 0001, like V2 after V1
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # CREATE TABLE tool_call_traces (id SERIAL PRIMARY KEY, agent_id INT REFERENCES agents ...)
    op.create_table(
        "tool_call_traces",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_id", sa.Integer(), sa.ForeignKey("agents.id"), nullable=False),
        sa.Column("server", sa.String(length=50), nullable=False),
        sa.Column("tool", sa.String(length=100), nullable=False),
        sa.Column("arguments", sa.JSON(), nullable=False),
        sa.Column("decision", sa.String(length=20), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    # Indexes for "calls by this agent" and "newest first", like @Index in JPA.
    op.create_index("ix_tool_call_traces_agent_id", "tool_call_traces", ["agent_id"])
    op.create_index("ix_tool_call_traces_created_at", "tool_call_traces", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_tool_call_traces_created_at", table_name="tool_call_traces")
    op.drop_index("ix_tool_call_traces_agent_id", table_name="tool_call_traces")
    op.drop_table("tool_call_traces")
