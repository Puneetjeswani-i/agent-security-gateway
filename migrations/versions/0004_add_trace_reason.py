"""Add tool_call_traces.reason (M6 part 2).

Why a call was stopped: quarantined, policy, rate_limited, daily_limit or
limits_unavailable. Empty (NULL) for calls that were allowed, and for every row
saved before this migration.

Spring twin: a Flyway file like V4__add_trace_reason.sql
(ALTER TABLE tool_call_traces ADD COLUMN reason VARCHAR(30)).

Revision ID: 0004
Revises: 0003
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("tool_call_traces", sa.Column("reason", sa.String(length=30), nullable=True))


def downgrade() -> None:
    op.drop_column("tool_call_traces", "reason")
