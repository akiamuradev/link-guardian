"""Repository abstraction for analysis history."""

from typing import Protocol

from link_guardian.domain.models import AnalysisResult


class AnalysisRepository(Protocol):
    """Persistence contract kept independent from SQLAlchemy."""

    async def save(self, result: AnalysisResult) -> AnalysisResult:
        """Persist and return an analysis with its identifier."""

    async def get(self, analysis_id: int) -> AnalysisResult | None:
        """Return one stored analysis, if present."""

    async def list_recent(self, limit: int = 20) -> list[AnalysisResult]:
        """Return newest analyses with a bounded result count."""
