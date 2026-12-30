"""Create the audit_log table (M10): the hash-chained, append-only audit log.

One row per saved trace. Each row holds the previous row's hash (prev_hash) and its
own hash over prev_hash plus its fields, so editing or deleting a row breaks the chain.

Spring twin: a Flyway file like V7__create_audit_log.sql.

Revision ID: 0007
Revises: 0006
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_log",
        # We choose seq ourselves (1, 2, 3, ...), so no auto-increment.
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("at", sa.String(length=40), nullable=False),
        sa.Column("trace_id", sa.Integer(), nullable=True),
        sa.Column("agent", sa.String(length=100), nullable=False),
        sa.Column("server", sa.String(length=50), nullable=False),
        sa.Column("tool", sa.String(length=100), nullable=False),
        sa.Column("decision", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.String(length=30), nullable=True),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("args_summary", sa.Text(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("audit_log")
