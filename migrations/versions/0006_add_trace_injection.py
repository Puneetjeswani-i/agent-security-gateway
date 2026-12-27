"""Add tool_call_traces.injection_tier and injection_score (M9 part 1).

What the prompt-injection check said about a tool's result: which tier answered
("rules", "classifier", "judge" or "error") and the attack score from 0.0 to 1.0.
Empty (NULL) when nothing was checked, and for every row saved before this migration.

Spring twin: a Flyway file like V6__add_trace_injection.sql
(ALTER TABLE tool_call_traces ADD COLUMN injection_tier VARCHAR(20),
                              ADD COLUMN injection_score DOUBLE PRECISION).

Revision ID: 0006
Revises: 0005
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "tool_call_traces", sa.Column("injection_tier", sa.String(length=20), nullable=True)
    )
    op.add_column("tool_call_traces", sa.Column("injection_score", sa.Float(), nullable=True))


def downgrade() -> None:
    op.drop_column("tool_call_traces", "injection_score")
    op.drop_column("tool_call_traces", "injection_tier")
