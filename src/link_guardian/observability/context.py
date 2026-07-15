"""Request-scoped context shared by application logs."""

from contextvars import ContextVar, Token

_REQUEST_ID: ContextVar[str | None] = ContextVar("link_guardian_request_id", default=None)


def get_request_id() -> str | None:
    """Return the request identifier bound to the current async context."""

    return _REQUEST_ID.get()


def set_request_id(request_id: str) -> Token[str | None]:
    """Bind one request identifier and return a token for safe cleanup."""

    return _REQUEST_ID.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Restore the previous request context."""

    _REQUEST_ID.reset(token)
