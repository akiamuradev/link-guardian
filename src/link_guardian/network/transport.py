"""HTTP transport that connects only to an explicitly pinned IP address."""

import ssl
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import httpx

from link_guardian.network.errors import NetworkErrorCode, NetworkInspectionError
from link_guardian.network.target import SafeTarget

TransportFactory = Callable[[ssl.SSLContext], httpx.AsyncBaseTransport]


@dataclass(frozen=True, slots=True)
class ResponseMetadata:
    """Response metadata captured without consuming the response body."""

    status_code: int
    location: str | None


class SafeRequestTransport(Protocol):
    """Contract for sending a request to a prevalidated pinned address."""

    async def fetch(self, method: str, target: SafeTarget, pinned_ip: str) -> ResponseMetadata:
        """Return response headers without reading the body."""


def _default_transport_factory(ssl_context: ssl.SSLContext) -> httpx.AsyncBaseTransport:
    return httpx.AsyncHTTPTransport(
        verify=ssl_context,
        trust_env=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
        retries=0,
    )


def _caused_by_tls_error(error: BaseException) -> bool:
    current: BaseException | None = error
    while current is not None:
        if isinstance(current, ssl.SSLError):
            return True
        current = current.__cause__ or current.__context__
    return False


class PinnedAddressTransport:
    """Rewrite connection authority to a checked IP while preserving Host and SNI."""

    def __init__(
        self,
        *,
        timeout_seconds: float,
        user_agent: str,
        transport_factory: TransportFactory = _default_transport_factory,
    ) -> None:
        context = ssl.create_default_context()
        self._timeout = httpx.Timeout(timeout_seconds)
        self._user_agent = user_agent
        self._ssl_context = context
        self._transport_factory = transport_factory

    async def fetch(self, method: str, target: SafeTarget, pinned_ip: str) -> ResponseMetadata:
        """Connect to the pinned IP and retain original virtual-host TLS semantics."""

        pinned_url = httpx.URL(target.url).copy_with(host=pinned_ip)
        extensions = {"sni_hostname": target.hostname} if target.scheme == "https" else None
        headers = {
            "Host": target.host_header,
            "Accept": "text/html,application/xhtml+xml",
            "User-Agent": self._user_agent,
            "Connection": "close",
        }
        transport = self._transport_factory(self._ssl_context)
        try:
            async with httpx.AsyncClient(
                transport=transport,
                timeout=self._timeout,
                follow_redirects=False,
                trust_env=False,
                headers={},
            ) as client:
                async with client.stream(
                    method,
                    pinned_url,
                    headers=headers,
                    cookies=None,
                    auth=None,
                    extensions=extensions,
                ) as response:
                    return ResponseMetadata(
                        status_code=response.status_code,
                        location=response.headers.get("location"),
                    )
        except httpx.ConnectTimeout as exc:
            raise NetworkInspectionError(
                NetworkErrorCode.CONNECT_TIMEOUT,
                "Соединение с удалённым узлом превысило допустимое время.",
            ) from exc
        except httpx.ConnectError as exc:
            if _caused_by_tls_error(exc):
                raise NetworkInspectionError(
                    NetworkErrorCode.TLS_ERROR,
                    "Не удалось подтвердить защищённое TLS-соединение.",
                ) from exc
            raise NetworkInspectionError(
                NetworkErrorCode.CONNECT_ERROR,
                "Соединение с удалённым узлом не установлено.",
            ) from exc
        except httpx.TimeoutException as exc:
            raise NetworkInspectionError(
                NetworkErrorCode.REQUEST_TIMEOUT,
                "Сетевой запрос превысил допустимое время.",
            ) from exc
        except httpx.TransportError as exc:
            raise NetworkInspectionError(
                NetworkErrorCode.CONNECT_ERROR,
                "Сетевой запрос не выполнен.",
            ) from exc
