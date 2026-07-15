from datetime import UTC, datetime

import pytest
from pytest import MonkeyPatch
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from link_guardian.db import create_engine, create_session_factory
from link_guardian.domain.models import AnalysisResult, Reason, Verdict
from link_guardian.repositories.sqlalchemy import AnalysisRecord, SQLAlchemyAnalysisRepository


async def test_repository_round_trip(database_url: str) -> None:
    engine = create_engine(database_url)
    repository = SQLAlchemyAnalysisRepository(create_session_factory(engine))
    original = AnalysisResult(
        submitted_url="https://example.com",
        final_url="https://example.com/",
        risk_score=5,
        verdict=Verdict.LOW_RISK,
        reasons=[Reason(code="test", message="Тестовая причина", score_delta=5)],
        checked_at=datetime.now(UTC),
    )

    saved = await repository.save(original)
    loaded = await repository.get(saved.id or 0)

    assert saved.id is not None
    assert loaded is not None
    assert loaded.risk_score == 5
    assert loaded.verdict is Verdict.LOW_RISK
    assert loaded.reasons[0].code == "test"
    assert len(await repository.list_recent()) == 1
    await engine.dispose()


async def test_repository_rolls_back_when_write_transaction_fails(
    database_url: str,
    monkeypatch: MonkeyPatch,
) -> None:
    engine = create_engine(database_url)
    session_factory = create_session_factory(engine)
    repository = SQLAlchemyAnalysisRepository(session_factory)

    async def fail_refresh(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic refresh failure")

    monkeypatch.setattr(AsyncSession, "refresh", fail_refresh)
    result = AnalysisResult(
        submitted_url="https://rollback.example.test/",
        risk_score=0,
        verdict=Verdict.LOW_RISK,
        reasons=[],
        checked_at=datetime.now(UTC),
    )

    with pytest.raises(RuntimeError, match="synthetic refresh failure"):
        await repository.save(result)

    async with session_factory() as session:
        count = await session.scalar(select(func.count()).select_from(AnalysisRecord))

    assert count == 0
    await engine.dispose()
