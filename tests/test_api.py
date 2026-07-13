from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import httpx
from fastapi import FastAPI

from link_guardian.api.dependencies import get_analysis_service
from link_guardian.api.routes import router
from link_guardian.domain.models import AnalysisResult, Reason, Verdict
from link_guardian.url_normalization import URLNormalizationError


class StubService:
    def __init__(self) -> None:
        self.received: list[str] = []

    async def analyze(self, url: str) -> AnalysisResult:
        self.received.append(url)
        if not url.strip().lower().startswith(("http://", "https://")):
            raise URLNormalizationError("Invalid scheme.")
        return AnalysisResult(
            id=1,
            submitted_url=url,
            final_url=url,
            risk_score=0,
            verdict=Verdict.LOW_RISK,
            reasons=[Reason(code="stub", message="Проверено", score_delta=0)],
            checked_at=datetime.now(UTC),
        )


@asynccontextmanager
async def empty_lifespan(app: FastAPI) -> AsyncIterator[None]:
    yield


async def test_create_analysis_api_contract() -> None:
    app = FastAPI(lifespan=empty_lifespan)
    app.include_router(router)
    app.dependency_overrides[get_analysis_service] = lambda: StubService()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/v1/analyses", json={"url": "https://example.com"})

    assert response.status_code == 201
    payload = response.json()
    assert payload["risk_score"] == 0
    assert payload["verdict"] == "low_risk"
    assert payload["reasons"]
    assert "не гарантирует" in payload["disclaimer"]


async def test_rejects_non_http_url() -> None:
    app = FastAPI(lifespan=empty_lifespan)
    app.include_router(router)
    app.dependency_overrides[get_analysis_service] = lambda: StubService()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/v1/analyses", json={"url": "file:///etc/passwd"})

    assert response.status_code == 422


async def test_api_passes_original_url_string_to_unified_normalizer_flow() -> None:
    service = StubService()
    app = FastAPI(lifespan=empty_lifespan)
    app.include_router(router)
    app.dependency_overrides[get_analysis_service] = lambda: service
    transport = httpx.ASGITransport(app=app)
    original = "  HTTPS://EXAMPLE.COM:443/path?b=2&a=1  "

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/v1/analyses", json={"url": original})

    assert response.status_code == 201
    assert service.received == [original]
