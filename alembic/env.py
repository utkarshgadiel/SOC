import os
from logging.config import fileConfig
from pathlib import Path

# ── Load environment variables from .env ─────────────────────────────────
from dotenv import load_dotenv
load_dotenv()

from sqlalchemy import engine_from_config
from sqlalchemy import pool

from alembic import context

# ── Import ORM Base for autogenerate ─────────────────────────────────────
from detection.models.orm import Base

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# add your model's MetaData object here
# for 'autogenerate' support
target_metadata = Base.metadata


def _get_database_url() -> str:
    """Build database URL from environment variables."""
    host = os.environ.get("GADIEL_DB_HOST", "localhost")
    port = os.environ.get("GADIEL_DB_PORT", "5432")
    db_name = os.environ.get("GADIEL_DB_NAME", "gadiel_soc")
    user = os.environ.get("GADIEL_DB_USER", "postgres")
    password = os.environ.get("GADIEL_DB_PASSWORD", "")
    
    # Use psycopg2 (sync) for Alembic, not asyncpg (async)
    return f"postgresql+psycopg2://{user}:{password}@{host}:{port}/{db_name}"

# other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = _get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.

    """
    url = _get_database_url()
    connectable = engine_from_config(
        {"sqlalchemy.url": url},
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
