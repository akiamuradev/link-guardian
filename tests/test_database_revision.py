import shutil
from pathlib import Path

import pytest
from pytest import MonkeyPatch
from sqlalchemy import text

import link_guardian.db as database_module
from link_guardian.db import (
    DatabaseSchemaError,
    RepositoryRevisionState,
    create_engine,
    load_repository_revision_state,
    validate_database_schema,
    validate_revision_state,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[1]


async def _replace_database_revision(database_url: str, revision: str | None) -> None:
    engine = create_engine(database_url)
    async with engine.begin() as connection:
        await connection.execute(text("DELETE FROM alembic_version"))
        if revision is not None:
            await connection.execute(
                text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
                {"revision": revision},
            )
    await engine.dispose()


async def test_current_database_revision_matches_repository_head(database_url: str) -> None:
    engine = create_engine(database_url)

    await validate_database_schema(engine)

    await engine.dispose()


async def test_missing_database_revision_is_rejected(database_url: str) -> None:
    await _replace_database_revision(database_url, None)
    engine = create_engine(database_url)

    with pytest.raises(DatabaseSchemaError, match="отсутствует.*alembic upgrade head"):
        await validate_database_schema(engine)

    await engine.dispose()


def test_database_revision_behind_head_is_rejected() -> None:
    state = RepositoryRevisionState(
        heads=frozenset({"revision_2"}),
        known_revisions=frozenset({"revision_1", "revision_2"}),
    )

    with pytest.raises(DatabaseSchemaError, match="отстаёт.*alembic upgrade head"):
        validate_revision_state(["revision_1"], state)


async def test_unknown_database_revision_is_rejected(database_url: str) -> None:
    await _replace_database_revision(database_url, "unknown_revision")
    engine = create_engine(database_url)

    with pytest.raises(DatabaseSchemaError, match="неизвестную.*alembic upgrade head"):
        await validate_database_schema(engine)

    await engine.dispose()


def test_multiple_repository_heads_are_rejected() -> None:
    state = RepositoryRevisionState(
        heads=frozenset({"head_a", "head_b"}),
        known_revisions=frozenset({"head_a", "head_b"}),
    )

    with pytest.raises(DatabaseSchemaError, match="heads.*alembic upgrade head"):
        validate_revision_state(["head_a"], state)


def test_repository_revision_uses_explicit_alembic_config_in_installed_layout(
    tmp_path: Path,
    monkeypatch: MonkeyPatch,
) -> None:
    deployment_root = tmp_path / "app"
    deployment_root.mkdir()
    shutil.copy2(_PROJECT_ROOT / "alembic.ini", deployment_root / "alembic.ini")
    shutil.copytree(_PROJECT_ROOT / "migrations", deployment_root / "migrations")

    monkeypatch.setattr(database_module, "_PROJECT_ROOT", tmp_path / "site-packages")
    monkeypatch.setenv("ALEMBIC_CONFIG", str(deployment_root / "alembic.ini"))
    monkeypatch.chdir(tmp_path)

    state = load_repository_revision_state()

    assert state.heads == frozenset({"20260713_01"})
    assert "20260713_01" in state.known_revisions
