"""SQLAlchemy engine and session factory setup."""

import os
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, inspect
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

_REQUIRED_TABLES = frozenset({"analyses", "alembic_version"})
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_ALEMBIC_CONFIG_ENV = "ALEMBIC_CONFIG"


class DatabaseSchemaError(RuntimeError):
    """Raised when the database has not been migrated to a usable schema."""


@dataclass(frozen=True, slots=True)
class RepositoryRevisionState:
    """Known revisions and heads loaded from the repository migration graph."""

    heads: frozenset[str]
    known_revisions: frozenset[str]


def load_repository_revision_state() -> RepositoryRevisionState:
    """Load migration heads without executing Alembic environment or migrations."""

    configured_path = os.environ.get(_ALEMBIC_CONFIG_ENV)
    config_path = Path(configured_path) if configured_path else _PROJECT_ROOT / "alembic.ini"
    if not config_path.is_absolute():
        config_path = Path.cwd() / config_path
    config_path = config_path.resolve()

    alembic_config = Config(str(config_path))
    script_location = alembic_config.get_main_option("script_location")
    if not script_location:
        raise DatabaseSchemaError(
            f"Alembic configuration {config_path} does not define script_location. "
            "Run `alembic upgrade head` after correcting the migration configuration."
        )
    script_path = Path(script_location)
    if not script_path.is_absolute():
        script_path = config_path.parent / script_path
    alembic_config.set_main_option("script_location", str(script_path.resolve()))
    scripts = ScriptDirectory.from_config(alembic_config)
    return RepositoryRevisionState(
        heads=frozenset(scripts.get_heads()),
        known_revisions=frozenset(revision.revision for revision in scripts.walk_revisions()),
    )


def validate_revision_state(
    current_heads: Collection[str],
    repository_state: RepositoryRevisionState,
) -> None:
    """Require one known database revision equal to the sole repository head."""

    repository_heads = set(repository_state.heads)
    if len(repository_heads) != 1:
        heads = ", ".join(sorted(repository_heads)) or "отсутствуют"
        raise DatabaseSchemaError(
            "Migration graph содержит несогласованное количество heads "
            f"({heads}). Выполните `alembic upgrade head` после согласования миграций."
        )

    database_heads = set(current_heads)
    if not database_heads:
        raise DatabaseSchemaError(
            "В базе отсутствует текущая Alembic revision. "
            "Выполните `alembic upgrade head` перед запуском приложения."
        )
    if len(database_heads) != 1:
        heads = ", ".join(sorted(database_heads))
        raise DatabaseSchemaError(
            f"База содержит несколько Alembic revisions ({heads}). "
            "Выполните `alembic upgrade head` после согласования миграций."
        )

    current_revision = next(iter(database_heads))
    if current_revision not in repository_state.known_revisions:
        raise DatabaseSchemaError(
            f"База содержит неизвестную Alembic revision {current_revision}. "
            "Проверьте migration graph и выполните `alembic upgrade head`."
        )

    repository_head = next(iter(repository_heads))
    if current_revision != repository_head:
        raise DatabaseSchemaError(
            f"База отстаёт от migration head: current={current_revision}, "
            f"head={repository_head}. Выполните `alembic upgrade head`."
        )


def _read_database_state(connection: Connection) -> tuple[set[str], tuple[str, ...]]:
    """Read table names and current Alembic heads on a sync connection."""

    tables = set(inspect(connection).get_table_names())
    if "alembic_version" not in tables:
        return tables, ()
    current_heads = MigrationContext.configure(connection).get_current_heads()
    return tables, current_heads


async def validate_database_schema(
    engine: AsyncEngine,
    required_tables: Collection[str] = _REQUIRED_TABLES,
) -> None:
    """Verify required tables and migration revision without modifying the database."""

    async with engine.connect() as connection:
        existing_tables, current_heads = await connection.run_sync(_read_database_state)

    missing_tables = sorted(set(required_tables) - existing_tables)
    if missing_tables:
        missing = ", ".join(missing_tables)
        raise DatabaseSchemaError(
            "Схема базы данных не готова: отсутствуют таблицы "
            f"{missing}. Выполните `alembic upgrade head` перед запуском приложения."
        )

    validate_revision_state(current_heads, load_repository_revision_state())


def create_engine(database_url: str) -> AsyncEngine:
    """Create one async engine with conservative dialect-specific options."""

    if make_url(database_url).get_backend_name() == "postgresql":
        return create_async_engine(database_url, pool_pre_ping=True)
    return create_async_engine(database_url)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create sessions that keep loaded state usable after commits."""

    return async_sessionmaker(engine, expire_on_commit=False)
