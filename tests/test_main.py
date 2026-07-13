from pathlib import Path

import httpx
import pytest
from alembic import command
from pytest import MonkeyPatch

from link_guardian.config import Settings
from link_guardian.db import DatabaseSchemaError
from link_guardian.main import create_app
from link_guardian.repositories.sqlalchemy import Base


async def test_app_serves_health_aliases_with_same_contract(database_url: str) -> None:
    settings = Settings(database_url=database_url)
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/health")
            legacy_health = await client.get("/api/v1/health")
            index = await client.get("/")

    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert legacy_health.status_code == 200
    assert legacy_health.json() == health.json()
    assert "default-src 'self'" in health.headers["content-security-policy"]
    assert index.status_code == 200
    assert "Link Guardian" in index.text


async def test_regular_startup_does_not_run_ddl_or_migrations(
    database_url: str,
    monkeypatch: MonkeyPatch,
) -> None:
    def fail_if_called(*args: object, **kwargs: object) -> None:
        raise AssertionError("Application startup must not run DDL or migrations.")

    monkeypatch.setattr(Base.metadata, "create_all", fail_if_called)
    monkeypatch.setattr(command, "upgrade", fail_if_called)
    app = create_app(Settings(database_url=database_url))

    async with app.router.lifespan_context(app):
        pass


async def test_startup_reports_missing_migrations(tmp_path: Path) -> None:
    database_path = tmp_path / "unmigrated.db"
    database_url = f"sqlite+aiosqlite:///{database_path.as_posix()}"
    app = create_app(Settings(database_url=database_url))

    with pytest.raises(DatabaseSchemaError, match="alembic upgrade head"):
        async with app.router.lifespan_context(app):
            pass
