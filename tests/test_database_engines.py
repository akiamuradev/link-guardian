from typing import cast

from pytest import MonkeyPatch
from sqlalchemy.ext.asyncio import AsyncEngine

from link_guardian import db


def test_sqlite_engine_uses_default_sqlalchemy_options(monkeypatch: MonkeyPatch) -> None:
    captured: dict[str, object] = {}
    sentinel = cast(AsyncEngine, object())

    def fake_create_async_engine(url: str, **kwargs: object) -> AsyncEngine:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return sentinel

    monkeypatch.setattr(db, "create_async_engine", fake_create_async_engine)

    engine = db.create_engine("sqlite+aiosqlite:///./test.db")

    assert engine is sentinel
    assert captured == {
        "url": "sqlite+aiosqlite:///./test.db",
        "kwargs": {},
    }


def test_postgres_engine_enables_pre_ping_without_sqlite_options(
    monkeypatch: MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    sentinel = cast(AsyncEngine, object())

    def fake_create_async_engine(url: str, **kwargs: object) -> AsyncEngine:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return sentinel

    monkeypatch.setattr(db, "create_async_engine", fake_create_async_engine)

    engine = db.create_engine(
        "postgresql+asyncpg://user:password@localhost:5432/link_guardian_test"
    )

    assert engine is sentinel
    options = cast(dict[str, object], captured["kwargs"])
    assert options == {"pool_pre_ping": True}
    assert "connect_args" not in options
