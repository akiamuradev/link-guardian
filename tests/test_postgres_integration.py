import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, delete, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine

from link_guardian.db import create_engine, create_session_factory, validate_database_schema
from link_guardian.domain.models import AnalysisResult, Reason, Verdict
from link_guardian.repositories.sqlalchemy import AnalysisRecord, SQLAlchemyAnalysisRepository

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_POSTGRES_TEST_URL_ENV = "LINK_GUARDIAN_TEST_POSTGRES_DATABASE_URL"


@pytest.fixture(scope="module")
def postgres_database_url() -> str:
    """Return only an explicitly configured async PostgreSQL test database URL."""

    database_url = os.environ.get(_POSTGRES_TEST_URL_ENV)
    if not database_url:
        pytest.skip(f"{_POSTGRES_TEST_URL_ENV} is not configured")
    parsed = make_url(database_url)
    if parsed.drivername != "postgresql+asyncpg":
        pytest.fail(f"{_POSTGRES_TEST_URL_ENV} must use postgresql+asyncpg")
    return database_url


@pytest.fixture(scope="module")
def migrated_postgres_database_url(postgres_database_url: str) -> str:
    """Apply repository migrations without exposing or replacing the test database."""

    alembic_config = Config(str(_PROJECT_ROOT / "alembic.ini"))
    alembic_config.set_main_option("path_separator", "os")
    alembic_config.set_main_option("script_location", str(_PROJECT_ROOT / "migrations"))
    with patch.dict(os.environ, {"DATABASE_URL": postgres_database_url}):
        command.upgrade(alembic_config, "head")
    return postgres_database_url


@pytest.fixture(scope="module")
async def postgres_engine(
    migrated_postgres_database_url: str,
) -> AsyncIterator[AsyncEngine]:
    """Provide one engine and clean only rows in the explicitly configured test database."""

    engine = create_engine(migrated_postgres_database_url)
    async with engine.begin() as connection:
        await connection.execute(delete(AnalysisRecord))
    try:
        yield engine
    finally:
        async with engine.begin() as connection:
            await connection.execute(delete(AnalysisRecord))
        await engine.dispose()


def _table_names(connection: Connection) -> set[str]:
    return set(inspect(connection).get_table_names())


@pytest.mark.postgres
async def test_postgres_migrations_and_repository_round_trip(
    postgres_engine: AsyncEngine,
) -> None:
    """Verify connection, migrations, JSON/timestamp persistence, and row cleanup."""

    await validate_database_schema(postgres_engine)
    async with postgres_engine.connect() as connection:
        assert await connection.scalar(text("SELECT 1")) == 1
        tables = await connection.run_sync(_table_names)
    assert {"analyses", "alembic_version"} <= tables

    session_factory = create_session_factory(postgres_engine)
    repository = SQLAlchemyAnalysisRepository(session_factory)
    original = AnalysisResult(
        submitted_url="https://postgres.example.test/",
        final_url="https://postgres.example.test/final",
        risk_score=12,
        verdict=Verdict.LOW_RISK,
        reasons=[Reason(code="postgres_test", message="Synthetic test reason", score_delta=12)],
        checked_at=datetime.now(UTC),
    )

    saved = await repository.save(original)
    loaded = await repository.get(saved.id or 0)

    assert saved.id is not None
    assert loaded is not None
    assert loaded.reasons == original.reasons
    assert loaded.checked_at.utcoffset() == original.checked_at.utcoffset()

    async with session_factory() as session:
        async with session.begin():
            await session.execute(delete(AnalysisRecord).where(AnalysisRecord.id == saved.id))
    assert await repository.get(saved.id) is None


@pytest.mark.postgres
async def test_postgres_transaction_rolls_back_on_error(postgres_engine: AsyncEngine) -> None:
    """Verify failed SQLAlchemy transaction does not persist a partial row."""

    submitted_url = "https://postgres-rollback.example.test/"
    session_factory = create_session_factory(postgres_engine)
    with pytest.raises(RuntimeError, match="synthetic transaction failure"):
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    AnalysisRecord(
                        submitted_url=submitted_url,
                        final_url=None,
                        risk_score=0,
                        verdict=Verdict.LOW_RISK.value,
                        reasons=[],
                        redirect_chain=[],
                        checked_at=datetime.now(UTC),
                    )
                )
                await session.flush()
                raise RuntimeError("synthetic transaction failure")

    async with session_factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(AnalysisRecord)
            .where(AnalysisRecord.submitted_url == submitted_url)
        )
    assert count == 0
