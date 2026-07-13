"""FastAPI dependency accessors."""

from fastapi import Request

from link_guardian.repositories.base import AnalysisRepository
from link_guardian.services.analysis import AnalysisService


def get_analysis_service(request: Request) -> AnalysisService:
    """Return the application-scoped analysis service."""

    return request.app.state.analysis_service  # type: ignore[no-any-return]


def get_analysis_repository(request: Request) -> AnalysisRepository:
    """Return the application-scoped analysis repository."""

    return request.app.state.analysis_repository  # type: ignore[no-any-return]
