"""Create the agents table.

Spring twin: a Flyway file like V1__create_agents.sql. Here the change is written
in Python, and it also says how to undo itself (downgrade).

Revision ID: 0001
Revises: (none, this is the first one)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# Alembic's chain of versions: this file's id, and the one before it.
revision: str = "0001"
down_revision: str | None = None  # None = first migration
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Same as: CREATE TABLE agents (id SERIAL PRIMARY KEY, name VARCHAR(100) UNIQUE ...)
    op.create_table(
        "agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("api_key_hash", sa.String(length=64), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.UniqueConstraint("name", name="uq_agents_name"),
        sa.UniqueConstraint("api_key_hash", name="uq_agents_api_key_hash"),
    )


def downgrade() -> None:
    # The undo button: DROP TABLE agents
    op.drop_table("agents")
