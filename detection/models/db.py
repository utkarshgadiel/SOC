"""
Async database engine and session factory for the Gadiel SOC Bhakti layer.

This module is the *single* connection pool for the entire Bhakti layer.
Both ``detection/`` and ``ai/`` import from here — ``ai/models/orm.py``
imports ``AsyncSession``, ``async_session_factory``, and ``get_db_session``
from this module rather than defining its own engine, ensuring exactly one
connection pool exists at runtime regardless of how many modules are loaded.

Configuration is driven entirely by environment variables; no values are
hard-coded.  The module validates required variables at import time and raises
``DatabaseConfigurationError`` with a clear message if any are missing, so
misconfigured deployments fail fast on startup rather than at the first query.

Environment variables
---------------------
Required:
    GADIEL_DB_HOST          Postgres hostname or IP.
    GADIEL_DB_PORT          Postgres port (default: 5432).
    GADIEL_DB_NAME          Database name.
    GADIEL_DB_USER          Database user.
    GADIEL_DB_PASSWORD      Database password.

Optional tuning:
    GADIEL_DB_POOL_SIZE         SQLAlchemy pool_size (default: 10).
    GADIEL_DB_MAX_OVERFLOW      SQLAlchemy max_overflow (default: 20).
    GADIEL_DB_POOL_TIMEOUT      Seconds to wait for a connection (default: 30).
    GADIEL_DB_POOL_RECYCLE      Seconds before a connection is recycled
                                (default: 1800 — 30 minutes).
    GADIEL_DB_ECHO              Set to ``"true"`` to echo SQL to the log
                                (default: false; never enable in production).
    GADIEL_DB_SSL_MODE          asyncpg ssl mode: ``disable`` | ``allow`` |
                                ``prefer`` | ``require`` | ``verify-ca`` |
                                ``verify-full`` (default: ``require``).
"""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------


class DatabaseConfigurationError(Exception):
    """Raised when required database environment variables are missing.

    Caught by the application startup routine; never caught silently.
    """


class DatabaseConnectionError(Exception):
    """Raised when the engine cannot establish a connection to Postgres.

    Wraps ``SQLAlchemyError`` to keep SQLAlchemy off the public exception
    surface of this module.
    """


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------


def _require_env(name: str) -> str:
    """Return the value of a required environment variable.

    Args:
        name: Environment variable name.

    Returns:
        The non-empty string value of the variable.

    Raises:
        DatabaseConfigurationError: The variable is unset or empty.
    """
    value = os.environ.get(name, "").strip()
    if not value:
        raise DatabaseConfigurationError(
            f"Required environment variable '{name}' is not set or is empty. "
            "Check your deployment configuration."
        )
    return value


def _optional_int(name: str, default: int) -> int:
    """Return an optional integer environment variable, falling back to a default.

    Args:
        name: Environment variable name.
        default: Value to return when the variable is unset.

    Returns:
        Parsed integer value.

    Raises:
        DatabaseConfigurationError: The variable is set but not a valid integer.
    """
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise DatabaseConfigurationError(
            f"Environment variable '{name}' must be an integer; got '{raw}'."
        )


def _optional_bool(name: str, default: bool) -> bool:
    """Return an optional boolean environment variable.

    Truthy string values: ``"1"``, ``"true"``, ``"yes"`` (case-insensitive).
    Everything else (including unset) is falsy.

    Args:
        name: Environment variable name.
        default: Value to return when the variable is unset.

    Returns:
        Boolean value.
    """
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes"}


# ---------------------------------------------------------------------------
# DSN builder
# ---------------------------------------------------------------------------

_VALID_SSL_MODES = frozenset(
    {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
)


def _build_dsn() -> str:
    """Construct the asyncpg DSN from environment variables.

    Uses the ``postgresql+asyncpg://`` scheme required by SQLAlchemy's async
    engine.

    Returns:
        A fully-qualified DSN string.

    Raises:
        DatabaseConfigurationError: A required variable is missing or the
            ssl_mode value is not one of the allowed asyncpg values.
    """
    host = _require_env("GADIEL_DB_HOST")
    port = _optional_int("GADIEL_DB_PORT", 5432)
    name = _require_env("GADIEL_DB_NAME")
    user = _require_env("GADIEL_DB_USER")
    password = _require_env("GADIEL_DB_PASSWORD")
    ssl_mode = os.environ.get("GADIEL_DB_SSL_MODE", "require").strip().lower()

    if ssl_mode not in _VALID_SSL_MODES:
        raise DatabaseConfigurationError(
            f"GADIEL_DB_SSL_MODE '{ssl_mode}' is not valid. "
            f"Allowed values: {sorted(_VALID_SSL_MODES)}."
        )

    # asyncpg expects ssl as a connect_arg, not in the DSN query string.
    # The ssl_mode is passed separately in _build_connect_args().
    dsn = f"postgresql+asyncpg://{user}:{password}@{host}:{port}/{name}"
    logger.debug(
        "Database DSN constructed.",
        extra={
            "host": host,
            "port": port,
            "database": name,
            "user": user,
            "ssl_mode": ssl_mode,
        },
    )
    return dsn


def _build_connect_args() -> dict:
    """Build the asyncpg-specific connect_args dict.

    asyncpg does not read ssl mode from the DSN query string; it must be
    passed as a ``ssl`` keyword argument.  We map the Postgres ssl mode
    string to the asyncpg-expected value here.

    Returns:
        A dict suitable for passing to ``create_async_engine(connect_args=...)``.
    """
    ssl_mode = os.environ.get("GADIEL_DB_SSL_MODE", "require").strip().lower()
    # asyncpg accepts the string directly for most modes; "disable" maps to False.
    ssl_value: str | bool = False if ssl_mode == "disable" else ssl_mode
    return {"ssl": ssl_value}


# ---------------------------------------------------------------------------
# Engine factory
# ---------------------------------------------------------------------------


def _create_engine() -> AsyncEngine:
    """Create and return the async SQLAlchemy engine.

    Called once at module load time (see ``_engine`` below).  Uses
    ``NullPool`` when ``GADIEL_DB_ECHO=true`` to simplify test teardown;
    uses the configured pool otherwise.

    Returns:
        A configured ``AsyncEngine`` instance.

    Raises:
        DatabaseConfigurationError: Any required environment variable is
            missing or invalid.
    """
    dsn = _build_dsn()
    connect_args = _build_connect_args()
    echo = _optional_bool("GADIEL_DB_ECHO", default=False)
    pool_size = _optional_int("GADIEL_DB_POOL_SIZE", default=10)
    max_overflow = _optional_int("GADIEL_DB_MAX_OVERFLOW", default=20)
    pool_timeout = _optional_int("GADIEL_DB_POOL_TIMEOUT", default=30)
    pool_recycle = _optional_int("GADIEL_DB_POOL_RECYCLE", default=1800)

    if echo:
        logger.warning(
            "GADIEL_DB_ECHO is enabled. SQL statements will be logged. "
            "This must never be enabled in production.",
            extra={"gadiel_db_echo": True},
        )
        # NullPool avoids connection-reuse issues in test/debug environments.
        engine = create_async_engine(
            dsn,
            echo=True,
            connect_args=connect_args,
            poolclass=NullPool,
        )
    else:
        engine = create_async_engine(
            dsn,
            echo=False,
            connect_args=connect_args,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
            pool_recycle=pool_recycle,
            pool_pre_ping=True,
        )

    logger.info(
        "Async database engine created.",
        extra={
            "pool_size": pool_size if not echo else "NullPool",
            "max_overflow": max_overflow if not echo else "NullPool",
            "pool_recycle_seconds": pool_recycle,
            "echo": echo,
        },
    )
    return engine


# ---------------------------------------------------------------------------
# Module-level singletons
# ---------------------------------------------------------------------------

#: The single async engine for the entire Bhakti layer.
#: ``ai/models/orm.py`` imports this directly.
engine: AsyncEngine = _create_engine()

#: Session factory bound to the shared engine.
#: ``ai/models/orm.py`` imports this directly.
async_session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


# ---------------------------------------------------------------------------
# Session dependency
# ---------------------------------------------------------------------------


@asynccontextmanager
async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Async context manager that yields a database session.

    Commits on clean exit; rolls back and re-raises on any exception.
    Closes the session in the finally block regardless of outcome.

    This is the *only* way service-layer code should obtain a session.
    Repository classes accept a session as a constructor argument so they
    remain testable with a mock or in-memory session.

    Usage::

        async with get_db_session() as session:
            result = await session.execute(select(SomeModel))

    Yields:
        An ``AsyncSession`` instance bound to the shared engine.

    Raises:
        DatabaseConnectionError: A ``SQLAlchemyError`` occurred during the
            session lifecycle (connection failure, transaction error, etc.).
    """
    session: AsyncSession = async_session_factory()
    try:
        yield session
        await session.commit()
        logger.debug("Database session committed successfully.")
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error(
            "Database session rolled back due to SQLAlchemyError.",
            extra={"error": str(exc), "error_type": type(exc).__name__},
            exc_info=True,
        )
        raise DatabaseConnectionError(
            f"Database operation failed: {exc}"
        ) from exc
    except Exception:
        await session.rollback()
        logger.error(
            "Database session rolled back due to unexpected exception.",
            exc_info=True,
        )
        raise
    finally:
        await session.close()
        logger.debug("Database session closed.")


# ---------------------------------------------------------------------------
# Startup / shutdown helpers
# ---------------------------------------------------------------------------


async def check_connection() -> None:
    """Verify that the engine can reach the database.

    Intended to be called once during application startup (e.g. from a
    FastAPI ``lifespan`` handler or an ``asyncio.run`` bootstrap script) so
    that misconfiguration or network failures surface immediately rather than
    at the first request.

    Raises:
        DatabaseConnectionError: The test query failed.
    """
    from sqlalchemy import text  # local import avoids circular at module level

    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        logger.info(
            "Database connectivity check passed.",
            extra={"host": os.environ.get("GADIEL_DB_HOST", "unknown")},
        )
    except SQLAlchemyError as exc:
        logger.critical(
            "Database connectivity check FAILED.",
            extra={"error": str(exc)},
            exc_info=True,
        )
        raise DatabaseConnectionError(
            f"Cannot connect to the database: {exc}"
        ) from exc


async def dispose_engine() -> None:
    """Dispose the engine and close all pooled connections.

    Call this during application shutdown (e.g. from the ``lifespan``
    shutdown handler) to ensure all connections are released cleanly before
    the process exits.

    This function is idempotent — calling it multiple times is safe.
    """
    await engine.dispose()
    logger.info("Database engine disposed; all connections released.")