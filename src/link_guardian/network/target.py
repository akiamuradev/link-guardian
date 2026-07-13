"""Outbound target construction from the shared normalized URL contract."""

from dataclasses import dataclass

from link_guardian.network.errors import NetworkErrorCode, UnsafeTargetError
from link_guardian.url_normalization import (
    NormalizedUrl,
    URLNormalizationError,
    normalize_url,
)


@dataclass(frozen=True, slots=True)
class PortPolicy:
    """Allowed destination ports grouped by URL scheme."""

    http: frozenset[int] = frozenset({80, 8080})
    https: frozenset[int] = frozenset({443, 8443})

    def allows(self, scheme: str, port: int) -> bool:
        """Return whether the scheme/port pair is explicitly allowed."""

        return port in (self.https if scheme == "https" else self.http)


@dataclass(frozen=True, slots=True)
class SafeTarget:
    """Network authority derived only from a previously normalized URL."""

    url: str
    scheme: str
    hostname: str
    port: int
    host_header: str


def safe_target_from_normalized(
    normalized: NormalizedUrl,
    port_policy: PortPolicy | None = None,
) -> SafeTarget:
    """Apply outbound port policy without reparsing or recanonicalizing the URL."""

    policy = port_policy or PortPolicy()
    if not policy.allows(normalized.scheme, normalized.port):
        raise UnsafeTargetError(
            NetworkErrorCode.PORT_BLOCKED,
            "The destination port is blocked by outbound network policy.",
        )

    host_for_header = (
        f"[{normalized.hostname}]" if ":" in normalized.hostname else normalized.hostname
    )
    default_port = 443 if normalized.scheme == "https" else 80
    host_header = (
        host_for_header
        if normalized.port == default_port
        else f"{host_for_header}:{normalized.port}"
    )
    return SafeTarget(
        url=normalized.normalized_url,
        scheme=normalized.scheme,
        hostname=normalized.hostname,
        port=normalized.port,
        host_header=host_header,
    )


def normalize_target(url: str, port_policy: PortPolicy | None = None) -> SafeTarget:
    """Legacy adapter delegating canonicalization to the shared normalizer."""

    try:
        normalized = normalize_url(url)
    except URLNormalizationError as exc:
        raise UnsafeTargetError(
            NetworkErrorCode.INVALID_URL,
            "The network address has an invalid format.",
        ) from exc
    return safe_target_from_normalized(normalized, port_policy)
