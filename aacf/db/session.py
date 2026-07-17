"""
Database engine factory and session management.
Supports SQLite (WAL mode for dev/demo) and PostgreSQL (optional multi-writer).
"""

from __future__ import annotations

import logging
from typing import AsyncGenerator, Optional

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from sqlmodel import SQLModel

logger = logging.getLogger(__name__)

_engine: Optional[AsyncEngine] = None
_session_factory: Optional[sessionmaker] = None


def create_engine(db_url: str, echo: bool = False) -> AsyncEngine:
    """
    Create and return the async SQLAlchemy engine.

    For SQLite, enables WAL mode for better concurrent read performance.
    For PostgreSQL, uses the provided URL directly.

    Args:
        db_url: Database URL (sqlite+aiosqlite:/// or postgresql+asyncpg://).
        echo: Enable SQL echo logging.

    Returns:
        AsyncEngine instance.
    """
    connect_args = {}
    kwargs = {}

    if "sqlite" in db_url:
        connect_args["check_same_thread"] = False
        # WAL mode for SQLite — better concurrent readers (Section 7)
        connect_args["timeout"] = 30
        # For in-memory SQLite (tests), use StaticPool
        if ":memory:" in db_url:
            kwargs["poolclass"] = StaticPool

    engine = create_async_engine(
        db_url,
        echo=echo,
        connect_args=connect_args,
        **kwargs,
    )
    logger.info("Database engine created: %s", db_url.split("@")[-1])  # Mask credentials
    return engine


async def init_db(engine: AsyncEngine) -> None:
    """
    Create all tables from SQLModel metadata.
    Idempotent — safe to call on every startup.

    Args:
        engine: Async engine instance.
    """
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

        # Enable WAL mode for SQLite
        if "sqlite" in str(engine.url):
            await conn.execute(text("PRAGMA journal_mode=WAL;"))
            await conn.execute(text("PRAGMA foreign_keys=ON;"))
            await conn.execute(text("PRAGMA synchronous=NORMAL;"))

    logger.info("Database initialized (all tables created).")


def get_session_factory(engine: AsyncEngine) -> sessionmaker:
    """
    Return the async session factory (singleton per engine).

    Args:
        engine: Async engine instance.

    Returns:
        sessionmaker configured for async sessions.
    """
    return sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )


async def get_async_session(
    session_factory: sessionmaker,
) -> AsyncGenerator[AsyncSession, None]:
    """
    Async context manager yielding a database session.
    Use as: async with get_async_session(factory) as session:

    Args:
        session_factory: The session factory from get_session_factory().

    Yields:
        AsyncSession instance.
    """
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# Module-level convenience functions for use with FastAPI dependency injection
def setup_db(db_url: str, echo: bool = False) -> tuple[AsyncEngine, sessionmaker]:
    """
    One-call setup: create engine and session factory.

    Returns:
        (AsyncEngine, sessionmaker) tuple.
    """
    global _engine, _session_factory
    _engine = create_engine(db_url, echo=echo)
    _session_factory = get_session_factory(_engine)
    return _engine, _session_factory


def get_engine() -> AsyncEngine:
    """Return the module-level engine (must call setup_db first)."""
    if _engine is None:
        raise RuntimeError("Database not initialized. Call setup_db() first.")
    return _engine


def get_factory() -> sessionmaker:
    """Return the module-level session factory (must call setup_db first)."""
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call setup_db() first.")
    return _session_factory
