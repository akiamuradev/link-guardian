import asyncio
import json
import logging
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from io import StringIO
from uuid import UUID

import httpx
from fastapi import FastAPI
from prometheus_client import CONTENT_TYPE_LATEST

from link_guardian.analyzers.url_features import LexicalURLAnalyzer
from link_guardian.api.routes import health_router
from link_guardian.config import Settings
from link_guardian.domain.models import AnalysisResult
from link_guardian.main import create_app
from link_guardian.network.client import NetworkInspection
from link_guardian.observability.context import get_request_id
from link_guardian.observability.logging import JsonFormatter
from link_guardian.observability.metrics import REGISTRY, render_metrics
from link_guardian.observability.middleware import observe_http_request_middleware
from link_guardian.reputation.mock import MockReputationProvider
from link_guardian.reputation.urlhaus import URLhausReputationProvider
from link_guardian.scoring import ScoringEngine, ScoringPolicy
from link_guardian.services.analysis import AnalysisService
from link_guardian.url_normalization import NormalizedUrl, URLNormalizer

_URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


@asynccontextmanager
async def _empty_lifespan(app: FastAPI) -> AsyncIterator[None]:
    yield


@contextmanager
def _captured_application_logs() -> Iterator[StringIO]:
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("link_guardian")
    original_handlers = logger.handlers[:]
    original_level = logger.level
    original_propagate = logger.propagate
    original_disabled = logger.disabled
    child_loggers = [
        candidate
        for name, candidate in logging.root.manager.loggerDict.items()
        if name.startswith("link_guardian.") and isinstance(candidate, logging.Logger)
    ]
    child_disabled = {candidate: candidate.disabled for candidate in child_loggers}
    logger.handlers = [handler]
    logger.setLevel(logging.INFO)
    logger.disabled = False
    logger.propagate = False
    for candidate in child_loggers:
        candidate.disabled = False
    try:
        yield stream
    finally:
        logger.handlers = original_handlers
        logger.setLevel(original_level)
        logger.disabled = original_disabled
        logger.propagate = original_propagate
        for candidate, disabled in child_disabled.items():
            candidate.disabled = disabled


def _http_app() -> FastAPI:
    app = FastAPI(lifespan=_empty_lifespan)
    app.include_router(health_router)

    @app.get("/context")
    async def context() -> dict[str, str | None]:
        before = get_request_id()
        await asyncio.sleep(0.01)
        return {"before": before, "after": get_request_id()}

    @app.get("/items/{item_id}")
    async def item(item_id: str) -> dict[str, str]:
        return {"item_id": item_id}

    app.middleware("http")(observe_http_request_middleware)
    return app


async def _request(
    app: FastAPI,
    path: str,
    *,
    request_id: str | None = None,
) -> httpx.Response:
    headers = {"X-Request-ID": request_id} if request_id is not None else None
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path, headers=headers)


class _MemoryRepository:
    async def save(self, result: AnalysisResult) -> AnalysisResult:
        return result.model_copy(update={"id": 101})

    async def get(self, analysis_id: int) -> AnalysisResult | None:
        return None

    async def list_recent(self, limit: int = 20) -> list[AnalysisResult]:
        return []


class _SuccessfulNetworkClient:
    async def inspect(self, url: NormalizedUrl) -> NetworkInspection:
        return NetworkInspection(final_url=url.normalized_url, redirect_chain=[])


class _FailingRepository(_MemoryRepository):
    def __init__(self, failure: str) -> None:
        self._failure = failure

    async def save(self, result: AnalysisResult) -> AnalysisResult:
        raise RuntimeError(self._failure)


def _analysis_service(repository: _MemoryRepository) -> AnalysisService:
    settings = Settings()
    return AnalysisService(
        URLNormalizer(max_length=settings.max_url_length),
        LexicalURLAnalyzer.from_settings(settings),
        [MockReputationProvider()],
        _SuccessfulNetworkClient(),
        ScoringEngine(ScoringPolicy.from_settings(settings)),
        repository,
        reputation_provider="mock",
    )


def test_json_log_is_valid_and_contains_required_fields() -> None:
    record = logging.LogRecord("link_guardian.test", logging.INFO, __file__, 1, "done", (), None)
    record.event = "test_event"

    payload = json.loads(JsonFormatter().format(record))

    assert payload["timestamp"]
    assert payload["level"] == "INFO"
    assert payload["event"] == "test_event"
    assert "request_id" in payload


async def test_request_id_is_created_and_returned() -> None:
    response = await _request(_http_app(), "/context")

    request_id = response.headers["X-Request-ID"]
    UUID(request_id)
    assert response.json() == {"before": request_id, "after": request_id}


async def test_incoming_request_id_is_returned() -> None:
    response = await _request(_http_app(), "/context", request_id="demo-request-123")

    assert response.headers["X-Request-ID"] == "demo-request-123"
    assert response.json()["before"] == "demo-request-123"


async def test_overlong_request_id_is_replaced() -> None:
    response = await _request(_http_app(), "/context", request_id="x" * 129)

    replacement = response.headers["X-Request-ID"]
    UUID(replacement)
    assert replacement != "x" * 129


async def test_parallel_request_ids_do_not_mix() -> None:
    app = _http_app()
    first, second = await asyncio.gather(
        _request(app, "/context", request_id="request-a"),
        _request(app, "/context", request_id="request-b"),
    )

    assert first.json() == {"before": "request-a", "after": "request-a"}
    assert second.json() == {"before": "request-b", "after": "request-b"}


async def test_http_log_omits_query_string_and_uses_route_template() -> None:
    secret_query = "query-secret-value"  # noqa: S105
    app = _http_app()

    with _captured_application_logs() as stream:
        response = await _request(
            app,
            f"/items/actual-id?token={secret_query}",
            request_id="log-request-id",
        )

    assert response.status_code == 200
    logs = stream.getvalue()
    assert secret_query not in logs
    assert "actual-id" not in logs
    event = json.loads(logs)
    assert event["event"] == "http_request_completed"
    assert event["path"] == "/items/{item_id}"
    assert event["request_id"] == "log-request-id"


async def test_health_and_metrics_do_not_emit_info_access_logs() -> None:
    app = _http_app()

    with _captured_application_logs() as stream:
        assert (await _request(app, "/health")).status_code == 200
        assert (await _request(app, "/metrics")).status_code == 200

    assert "http_request_completed" not in stream.getvalue()


async def test_metrics_endpoint_content_type_and_expected_collectors() -> None:
    response = await _request(_http_app(), "/metrics")

    assert response.status_code == 200
    assert response.headers["content-type"] == CONTENT_TYPE_LATEST
    body = response.text
    expected = {
        "link_guardian_http_requests_total",
        "link_guardian_http_request_duration_seconds",
        "link_guardian_analyses_total",
        "link_guardian_analysis_duration_seconds",
        "link_guardian_reputation_requests_total",
        "link_guardian_reputation_request_duration_seconds",
    }
    assert all(name in body for name in expected)
    assert "python_gc_" not in body
    assert "process_cpu_" not in body


async def test_http_counter_increases_with_bounded_labels() -> None:
    app = _http_app()
    labels = {"method": "GET", "route": "/items/{item_id}", "status_class": "2xx"}
    before = REGISTRY.get_sample_value("link_guardian_http_requests_total", labels) or 0

    await _request(app, "/items/42?url=https://not-a-label.test", request_id="not-a-label-id")

    after = REGISTRY.get_sample_value("link_guardian_http_requests_total", labels)
    assert after == before + 1
    metrics = render_metrics().decode()
    assert "https://not-a-label.test" not in metrics
    assert "not-a-label-id" not in metrics
    assert 'route="/items/{item_id}"' in metrics


async def test_analysis_metrics_and_logs_omit_database_url() -> None:
    database_url = "postgresql+asyncpg://user:private-password@db/example"  # noqa: S105
    labels = {"verdict": "low_risk", "reputation_provider": "mock"}
    before = REGISTRY.get_sample_value("link_guardian_analyses_total", labels) or 0

    with _captured_application_logs() as stream:
        result = await _analysis_service(_MemoryRepository()).analyze("https://example.com/")

    after = REGISTRY.get_sample_value("link_guardian_analyses_total", labels)
    assert after == before + 1
    event = json.loads(stream.getvalue())
    assert event["event"] == "analysis_completed"
    assert event["analysis_id"] == result.id
    assert database_url not in stream.getvalue()

    with _captured_application_logs() as failure_stream:
        try:
            await _analysis_service(_FailingRepository(database_url)).analyze(
                "https://example.com/"
            )
        except RuntimeError:
            pass
        else:
            raise AssertionError("Synthetic repository failure was not raised.")

    failed_event = json.loads(failure_stream.getvalue())
    assert failed_event["event"] == "analysis_failed"
    assert failed_event["error_type"] == "RuntimeError"
    assert database_url not in failure_stream.getvalue()


async def test_urlhaus_logs_and_metrics_omit_auth_key_and_url() -> None:
    auth_key = "private-urlhaus-key"  # noqa: S105
    analyzed_url = "https://example.test/path?token=private-query"  # noqa: S105
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"query_status": "no_results"})
        )
    )
    provider = URLhausReputationProvider(
        client,
        auth_key=auth_key,
        api_url=_URLHAUS_ENDPOINT,
    )
    labels = {"provider": "urlhaus", "outcome": "success"}
    before = REGISTRY.get_sample_value("link_guardian_reputation_requests_total", labels) or 0

    with _captured_application_logs() as stream:
        async with client:
            await provider.check(analyzed_url)

    after = REGISTRY.get_sample_value("link_guardian_reputation_requests_total", labels)
    assert after == before + 1
    event = json.loads(stream.getvalue())
    assert event["event"] == "reputation_request_completed"
    assert auth_key not in stream.getvalue()
    assert analyzed_url not in stream.getvalue()
    assert "private-query" not in render_metrics().decode()


def test_repeated_application_creation_does_not_register_duplicate_metrics() -> None:
    settings = Settings(database_url="sqlite+aiosqlite:///:memory:")

    first = create_app(settings)
    second = create_app(settings)

    assert first is not second
    assert render_metrics().count(b"# HELP link_guardian_http_requests_total") == 1
