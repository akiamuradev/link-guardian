"""Public JSON API endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from prometheus_client import CONTENT_TYPE_LATEST

from link_guardian.api.dependencies import get_analysis_repository, get_analysis_service
from link_guardian.domain.models import AnalysisResult, AnalyzeRequest
from link_guardian.observability.metrics import render_metrics
from link_guardian.repositories.base import AnalysisRepository
from link_guardian.services.analysis import AnalysisService
from link_guardian.url_normalization import URLNormalizationError

router = APIRouter(prefix="/api/v1", tags=["analysis"])
health_router = APIRouter(tags=["operations"])


@router.post(
    "/analyses",
    response_model=AnalysisResult,
    status_code=status.HTTP_201_CREATED,
)
async def analyze_url(
    payload: AnalyzeRequest,
    service: Annotated[AnalysisService, Depends(get_analysis_service)],
) -> AnalysisResult:
    """Create an explainable URL risk assessment."""

    try:
        return await service.analyze(payload.url)
    except URLNormalizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="URL has an invalid HTTP(S) format.",
        ) from exc


@router.get("/analyses/{analysis_id}", response_model=AnalysisResult)
async def get_analysis(
    analysis_id: int,
    repository: Annotated[AnalysisRepository, Depends(get_analysis_repository)],
) -> AnalysisResult:
    """Return one previously saved assessment."""

    result = await repository.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Анализ не найден.")
    return result


@router.get("/analyses", response_model=list[AnalysisResult])
async def list_analyses(
    repository: Annotated[AnalysisRepository, Depends(get_analysis_repository)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> list[AnalysisResult]:
    """Return recent assessment history."""

    return await repository.list_recent(limit)


@health_router.get("/health", tags=["operations"])
@router.get("/health", tags=["operations"])
async def health() -> dict[str, str]:
    """Return the shared health contract for current and legacy paths."""

    return {"status": "ok"}


@health_router.get("/metrics", tags=["operations"], response_class=Response)
async def metrics() -> Response:
    """Expose process-local Link Guardian metrics without external calls."""

    return Response(render_metrics(), headers={"Content-Type": CONTENT_TYPE_LATEST})
