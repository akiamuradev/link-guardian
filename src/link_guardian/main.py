"""FastAPI application composition root."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from link_guardian import __version__
from link_guardian.analyzers.url_features import LexicalURLAnalyzer
from link_guardian.api.routes import health_router, router
from link_guardian.config import Settings, get_settings
from link_guardian.db import create_engine, create_session_factory, validate_database_schema
from link_guardian.network.client import SafeURLClient
from link_guardian.network.dns_guard import DNSGuard, DNSPythonResolver
from link_guardian.network.transport import PinnedAddressTransport
from link_guardian.observability.logging import configure_logging
from link_guardian.observability.middleware import observe_http_request_middleware
from link_guardian.repositories.sqlalchemy import SQLAlchemyAnalysisRepository
from link_guardian.reputation.factory import reputation_provider_lifespan
from link_guardian.scoring import ScoringEngine, ScoringPolicy
from link_guardian.services.analysis import AnalysisService
from link_guardian.url_normalization import URLNormalizer

_STATIC_DIR = Path(__file__).parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build an application with explicit dependency composition."""

    active_settings = settings or get_settings()
    configure_logging(active_settings.log_level, active_settings.log_format)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(active_settings.database_url)
        try:
            await validate_database_schema(engine)
            repository = SQLAlchemyAnalysisRepository(create_session_factory(engine))
            normalizer = URLNormalizer(max_length=active_settings.max_url_length)
            network_client = SafeURLClient(
                PinnedAddressTransport(
                    timeout_seconds=active_settings.request_timeout_seconds,
                    user_agent=active_settings.user_agent,
                ),
                DNSGuard(DNSPythonResolver(active_settings.dns_lifetime_seconds)),
                max_redirects=active_settings.max_redirects,
                normalizer=normalizer,
            )
            async with reputation_provider_lifespan(active_settings) as reputation_provider:
                application.state.analysis_repository = repository
                application.state.analysis_service = AnalysisService(
                    normalizer,
                    LexicalURLAnalyzer.from_settings(active_settings),
                    [reputation_provider],
                    network_client,
                    ScoringEngine(ScoringPolicy.from_settings(active_settings)),
                    repository,
                    reputation_provider=active_settings.reputation_provider,
                )
                yield
        finally:
            await engine.dispose()

    application = FastAPI(
        title=active_settings.app_name,
        description="Объяснимая оценка риска URL без гарантий безопасности.",
        version=__version__,
        lifespan=lifespan,
    )
    application.include_router(router)
    application.include_router(health_router)
    application.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")
    application.middleware("http")(observe_http_request_middleware)

    @application.middleware("http")
    async def security_headers(request: Request, call_next: object) -> Response:
        """Add browser hardening headers to every response."""

        response = await call_next(request)  # type: ignore[operator]
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response  # type: ignore[no-any-return]

    @application.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        """Serve the local single-page interface."""

        return FileResponse(_STATIC_DIR / "index.html")

    return application


app = create_app()
