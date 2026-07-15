"""SQLAlchemy implementation of analysis persistence."""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Integer, String, Text, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from link_guardian.domain.models import AnalysisResult, Reason, RedirectHop, Verdict


class Base(DeclarativeBase):
    """Declarative metadata base used by Alembic."""


class AnalysisRecord(Base):
    """Database representation of an explainable analysis."""

    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    submitted_url: Mapped[str] = mapped_column(Text)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer)
    verdict: Mapped[str] = mapped_column(String(32))
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    redirect_chain: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SQLAlchemyAnalysisRepository:
    """Persist analysis results using short-lived async sessions."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def save(self, result: AnalysisResult) -> AnalysisResult:
        """Insert a result and return a copy with the generated identifier."""

        record = AnalysisRecord(
            submitted_url=str(result.submitted_url),
            final_url=str(result.final_url) if result.final_url else None,
            risk_score=result.risk_score,
            verdict=result.verdict.value,
            reasons=[reason.model_dump(mode="json") for reason in result.reasons],
            redirect_chain=[hop.model_dump(mode="json") for hop in result.redirect_chain],
            checked_at=result.checked_at,
        )
        async with self._session_factory() as session:
            async with session.begin():
                session.add(record)
                await session.flush()
                await session.refresh(record)
        return result.model_copy(update={"id": record.id})

    async def get(self, analysis_id: int) -> AnalysisResult | None:
        """Fetch a result by primary key."""

        async with self._session_factory() as session:
            record = await session.get(AnalysisRecord, analysis_id)
        return self._to_domain(record) if record else None

    async def list_recent(self, limit: int = 20) -> list[AnalysisResult]:
        """Fetch newest results, with defense-in-depth limit bounds."""

        safe_limit = min(max(limit, 1), 100)
        statement = (
            select(AnalysisRecord).order_by(AnalysisRecord.checked_at.desc()).limit(safe_limit)
        )
        async with self._session_factory() as session:
            records = (await session.scalars(statement)).all()
        return [self._to_domain(record) for record in records]

    @staticmethod
    def _to_domain(record: AnalysisRecord) -> AnalysisResult:
        return AnalysisResult(
            id=record.id,
            submitted_url=record.submitted_url,
            final_url=record.final_url,
            risk_score=record.risk_score,
            verdict=Verdict(record.verdict),
            reasons=[Reason.model_validate(reason) for reason in record.reasons],
            redirect_chain=[RedirectHop.model_validate(hop) for hop in record.redirect_chain],
            checked_at=record.checked_at,
        )
