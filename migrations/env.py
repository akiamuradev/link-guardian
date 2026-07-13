"""Alembic migration environment using the application database settings."""

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, engine_from_config, pool
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_engine_from_config

from link_guardian.config import get_database_url
from link_guardian.repositories.sqlalchemy import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _engine_configuration() -> dict[str, str]:
    """Build Alembic engine settings with the application URL as the authority."""

    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_database_url()
    return configuration


def run_migrations_offline() -> None:
    """Run migrations without creating an engine."""

    context.configure(
        url=get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_migrations(connection: Connection) -> None:
    """Configure and execute migrations on an existing sync connection."""

    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


def _run_sync_migrations(configuration: dict[str, str]) -> None:
    """Run migrations for a synchronous SQLAlchemy dialect."""

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        _run_migrations(connection)


async def _run_async_migrations(configuration: dict[str, str]) -> None:
    """Run migrations for an asynchronous SQLAlchemy dialect."""

    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    """Select a migration engine compatible with the configured SQLAlchemy URL."""

    configuration = _engine_configuration()
    dialect = make_url(configuration["sqlalchemy.url"]).get_dialect()
    if dialect.is_async:
        asyncio.run(_run_async_migrations(configuration))
    else:
        _run_sync_migrations(configuration)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
