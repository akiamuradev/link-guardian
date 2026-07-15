"""Low-cardinality Prometheus metrics owned by Link Guardian."""

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

REGISTRY = CollectorRegistry()

HTTP_REQUESTS_TOTAL = Counter(
    "link_guardian_http_requests_total",
    "Completed HTTP requests.",
    ("method", "route", "status_class"),
    registry=REGISTRY,
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "link_guardian_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ("method", "route"),
    registry=REGISTRY,
)
ANALYSES_TOTAL = Counter(
    "link_guardian_analyses_total",
    "Completed URL analyses.",
    ("verdict", "reputation_provider"),
    registry=REGISTRY,
)
ANALYSIS_DURATION_SECONDS = Histogram(
    "link_guardian_analysis_duration_seconds",
    "URL analysis duration in seconds.",
    ("reputation_provider",),
    registry=REGISTRY,
)
REPUTATION_REQUESTS_TOTAL = Counter(
    "link_guardian_reputation_requests_total",
    "Reputation provider requests.",
    ("provider", "outcome"),
    registry=REGISTRY,
)
REPUTATION_REQUEST_DURATION_SECONDS = Histogram(
    "link_guardian_reputation_request_duration_seconds",
    "Reputation provider request duration in seconds.",
    ("provider",),
    registry=REGISTRY,
)


def observe_http_request(method: str, route: str, status_code: int, duration: float) -> None:
    """Record one completed HTTP request using bounded labels."""

    status_class = f"{status_code // 100}xx"
    HTTP_REQUESTS_TOTAL.labels(method=method, route=route, status_class=status_class).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(method=method, route=route).observe(duration)


def observe_analysis(verdict: str, provider: str, duration: float) -> None:
    """Record one successfully completed analysis."""

    ANALYSES_TOTAL.labels(verdict=verdict, reputation_provider=provider).inc()
    ANALYSIS_DURATION_SECONDS.labels(reputation_provider=provider).observe(duration)


def observe_reputation_request(provider: str, outcome: str, duration: float) -> None:
    """Record one bounded reputation provider outcome."""

    REPUTATION_REQUESTS_TOTAL.labels(provider=provider, outcome=outcome).inc()
    REPUTATION_REQUEST_DURATION_SECONDS.labels(provider=provider).observe(duration)


def render_metrics() -> bytes:
    """Render only Link Guardian's explicitly registered metrics."""

    return generate_latest(REGISTRY)
