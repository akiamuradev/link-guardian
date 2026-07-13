"""Header-only HTTP inspection with explicit redirect handling."""

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urljoin

from link_guardian.domain.models import RedirectHop
from link_guardian.network.dns_guard import DNSGuard
from link_guardian.network.errors import (
    NetworkErrorCode,
    NetworkInspectionError,
    UnsafeTargetError,
)
from link_guardian.network.target import PortPolicy, SafeTarget, safe_target_from_normalized
from link_guardian.network.transport import ResponseMetadata, SafeRequestTransport
from link_guardian.url_normalization import (
    NormalizedUrl,
    URLNormalizationError,
    URLNormalizer,
)

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_HEAD_FALLBACK_CODES = frozenset({405, 501})


def _resolve_redirect_url(base_url: str, location: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in location):
        raise UnsafeTargetError(
            NetworkErrorCode.INVALID_URL,
            "Redirect address has an invalid format.",
        )
    try:
        return urljoin(base_url, location)
    except ValueError as exc:
        raise UnsafeTargetError(
            NetworkErrorCode.INVALID_URL,
            "Redirect address has an invalid format.",
        ) from exc


@dataclass(frozen=True, slots=True)
class NetworkInspection:
    """Result of a response-header-only URL traversal."""

    final_url: str
    redirect_chain: list[RedirectHop]


class NetworkInspector(Protocol):
    """Contract used by the service layer for safe URL metadata inspection."""

    async def inspect(self, url: NormalizedUrl) -> NetworkInspection:
        """Inspect one URL without consuming its response body."""


class SafeURLClient:
    """Normalize, resolve, pin, and inspect every redirect hop independently."""

    def __init__(
        self,
        transport: SafeRequestTransport,
        dns_guard: DNSGuard,
        *,
        max_redirects: int,
        port_policy: PortPolicy | None = None,
        normalizer: URLNormalizer | None = None,
    ) -> None:
        self._transport = transport
        self._dns_guard = dns_guard
        self._max_redirects = max_redirects
        self._port_policy = port_policy or PortPolicy()
        self._normalizer = normalizer or URLNormalizer(max_length=2048)

    async def _send(self, method: str, target: SafeTarget) -> ResponseMetadata:
        addresses = await self._dns_guard.validate(target.hostname)
        pinned_ip = addresses[0]
        return await self._transport.fetch(method, target, pinned_ip)

    def _normalize_for_network(self, url: str) -> NormalizedUrl:
        try:
            return self._normalizer.normalize(url)
        except URLNormalizationError as exc:
            raise UnsafeTargetError(
                NetworkErrorCode.INVALID_URL,
                "The network address has an invalid format.",
            ) from exc

    async def inspect(self, url: NormalizedUrl | str) -> NetworkInspection:
        """Validate and pin every request while never consuming a response body."""

        current = url if isinstance(url, NormalizedUrl) else self._normalize_for_network(url)
        chain: list[RedirectHop] = []
        visited: set[str] = set()

        for redirect_count in range(self._max_redirects + 1):
            target = safe_target_from_normalized(current, self._port_policy)
            if target.url in visited:
                raise NetworkInspectionError(
                    NetworkErrorCode.REDIRECT_LOOP,
                    "Обнаружен цикл редиректов.",
                )
            visited.add(target.url)

            response = await self._send("HEAD", target)
            if response.status_code in _HEAD_FALLBACK_CODES:
                response = await self._send("GET", target)

            if response.status_code not in _REDIRECT_CODES or not response.location:
                return NetworkInspection(final_url=target.url, redirect_chain=chain)
            if redirect_count >= self._max_redirects:
                raise NetworkInspectionError(
                    NetworkErrorCode.REDIRECT_LIMIT,
                    "Превышен лимит редиректов.",
                )

            chain.append(RedirectHop(url=target.url, status_code=response.status_code))
            redirect_url = _resolve_redirect_url(target.url, response.location)
            current = self._normalize_for_network(redirect_url)

        raise NetworkInspectionError(
            NetworkErrorCode.REDIRECT_LIMIT,
            "Превышен лимит редиректов.",
        )


__all__ = ["NetworkInspection", "NetworkInspectionError", "NetworkInspector", "SafeURLClient"]
