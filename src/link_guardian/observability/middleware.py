"""HTTP request context, access logging, and metrics middleware."""

import logging
from time import perf_counter
from uuid import uuid4

from fastapi import Request, Response
from starlette.middleware.base import RequestResponseEndpoint

from link_guardian.observability.context import reset_request_id, set_request_id
from link_guardian.observability.metrics import observe_http_request

_LOGGER = logging.getLogger(__name__)
_REQUEST_ID_HEADER = "X-Request-ID"
_MAX_REQUEST_ID_LENGTH = 128
_QUIET_ROUTES = frozenset({"/health", "/api/v1/health", "/metrics"})


async def observe_http_request_middleware(
    request: Request,
    call_next: RequestResponseEndpoint,
) -> Response:
    """Bind request context and emit one bounded completion event."""

    request_id = _select_request_id(request.headers.get(_REQUEST_ID_HEADER))
    token = set_request_id(request_id)
    started = perf_counter()
    try:
        try:
            response = await call_next(request)
        except Exception:
            _record_completion(request, 500, perf_counter() - started)
            raise
        response.headers[_REQUEST_ID_HEADER] = request_id
        _record_completion(request, response.status_code, perf_counter() - started)
        return response
    finally:
        reset_request_id(token)


def _select_request_id(incoming: str | None) -> str:
    if incoming and len(incoming) <= _MAX_REQUEST_ID_LENGTH:
        return incoming
    return str(uuid4())


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else "unmatched"


def _record_completion(request: Request, status_code: int, duration: float) -> None:
    route = _route_template(request)
    method = request.method
    observe_http_request(method, route, status_code, duration)
    if route in _QUIET_ROUTES:
        return
    _LOGGER.info(
        "HTTP request completed.",
        extra={
            "event": "http_request_completed",
            "method": method,
            "path": route,
            "status_code": status_code,
            "duration_ms": round(duration * 1000, 3),
        },
    )
