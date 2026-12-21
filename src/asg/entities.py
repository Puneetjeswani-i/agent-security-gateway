"""Database tables (M2 step 1).

Spring twin: the @Entity classes. SQLAlchemy is the ORM here, the way Hibernate
is in Spring: it turns rows into Python objects and back.
"""

from sqlalchemy import MetaData, String, true
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Parent of every table class. Alembic reads Base.metadata to know the tables."""

    # Give unique constraints fixed names (uq_agents_name), so the tables here
    # and the ones the migration creates match exactly.
    metadata = MetaData(naming_convention={"uq": "uq_%(table_name)s_%(column_0_name)s"})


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
