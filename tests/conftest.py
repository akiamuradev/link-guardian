from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

_PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolate_reputation_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the test suite independent from a developer's ignored local .env."""

    monkeypatch.setenv("LINK_GUARDIAN_REPUTATION_PROVIDER", "mock")
    monkeypatch.setenv("LINK_GUARDIAN_URLHAUS_AUTH_KEY", "")
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_TRUSTED_REPUTATION_PROVIDERS", '["mock"]')


@pytest.fixture
def database_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Create an isolated SQLite database by applying the real Alembic migrations."""

    database_path = tmp_path / "link_guardian_test.db"
    database_url = f"sqlite+aiosqlite:///{database_path.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    alembic_config = Config(str(_PROJECT_ROOT / "alembic.ini"))
    alembic_config.set_main_option("path_separator", "os")
    alembic_config.set_main_option("script_location", str(_PROJECT_ROOT / "migrations"))
    command.upgrade(alembic_config, "head")
    return database_url
