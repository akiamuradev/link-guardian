"""Typed, user-safe errors for outbound network inspection."""

from enum import StrEnum


class NetworkErrorCode(StrEnum):
    """Stable diagnostic codes suitable for structured logs."""

    INVALID_URL = "invalid_url"
    PORT_BLOCKED = "port_blocked"
    UNSAFE_ADDRESS = "unsafe_address"
    DNS_TIMEOUT = "dns_timeout"
    DNS_FAILURE = "dns_failure"
    TLS_ERROR = "tls_error"
    CONNECT_TIMEOUT = "connect_timeout"
    REQUEST_TIMEOUT = "request_timeout"
    CONNECT_ERROR = "connect_error"
    REDIRECT_LOOP = "redirect_loop"
    REDIRECT_LIMIT = "redirect_limit"


class NetworkInspectionError(RuntimeError):
    """Base error with a safe message and a non-sensitive diagnostic code."""

    def __init__(self, code: NetworkErrorCode, public_message: str) -> None:
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class UnsafeTargetError(NetworkInspectionError):
    """Raised before connecting to a URL that violates the outbound policy."""


class DNSResolutionError(NetworkInspectionError):
    """Raised when complete DNS resolution cannot be obtained safely."""
