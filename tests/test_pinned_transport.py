import ssl
from collections.abc import AsyncIterator

import httpx
import pytest
from httpcore._backends.auto import AutoBackend
from httpcore._backends.base import AsyncNetworkStream

from link_guardian.network.errors import NetworkErrorCode, NetworkInspectionError
from link_guardian.network.target import normalize_target
from link_guardian.network.transport import PinnedAddressTransport


class BodyMustNotBeRead(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        raise AssertionError("Response body was consumed.")
        yield b""  # pragma: no cover

    async def aclose(self) -> None:
        return None


class RecordingNetworkStream(AsyncNetworkStream):
    def __init__(self) -> None:
        self._response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        self.writes: list[bytes] = []
        self.server_hostname: str | None = None
        self.ssl_context: ssl.SSLContext | None = None

    async def read(
        self,
        max_bytes: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore interface
    ) -> bytes:
        chunk, self._response = self._response[:max_bytes], self._response[max_bytes:]
        return chunk

    async def write(
        self,
        buffer: bytes,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore interface
    ) -> None:
        self.writes.append(buffer)

    async def aclose(self) -> None:
        return None

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore interface
    ) -> AsyncNetworkStream:
        self.ssl_context = ssl_context
        self.server_hostname = server_hostname
        return self

    def get_extra_info(self, info: str) -> object | None:
        return None


async def test_httpcore_connects_to_pinned_ipv4_with_original_tls_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingNetworkStream()
    connect_calls: list[tuple[str, int]] = []

    async def connect_tcp(
        backend: AutoBackend,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore interface
        local_address: str | None = None,
        socket_options: object | None = None,
    ) -> AsyncNetworkStream:
        connect_calls.append((host, port))
        return stream

    monkeypatch.setattr(AutoBackend, "connect_tcp", connect_tcp)
    transport = PinnedAddressTransport(timeout_seconds=1, user_agent="test-agent")

    await transport.fetch(
        "HEAD",
        normalize_target("https://example.com/test"),
        "93.184.216.34",
    )

    request_bytes = b"".join(stream.writes).lower()
    assert connect_calls == [("93.184.216.34", 443)]
    assert all(host != "example.com" for host, _port in connect_calls)
    assert b"host: example.com\r\n" in request_bytes
    assert stream.server_hostname == "example.com"
    assert stream.ssl_context is not None
    assert stream.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert stream.ssl_context.check_hostname


async def test_pinned_ip_host_header_and_sni_reach_actual_transport() -> None:
    requests: list[httpx.Request] = []
    contexts: list[ssl.SSLContext] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    def factory(context: ssl.SSLContext) -> httpx.AsyncBaseTransport:
        contexts.append(context)
        return httpx.MockTransport(handler)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=factory,
    )
    target = normalize_target("https://example.com/path")

    await transport.fetch("HEAD", target, "93.184.216.34")

    request = requests[0]
    assert request.url.host == "93.184.216.34"
    assert request.headers["host"] == "example.com"
    assert request.extensions["sni_hostname"] == "example.com"
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED
    assert contexts[0].check_hostname


async def test_streaming_get_never_consumes_response_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=BodyMustNotBeRead(), request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    await transport.fetch("GET", normalize_target("http://example.com/"), "93.184.216.34")


async def test_public_ipv6_is_used_as_the_transport_destination() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    await transport.fetch(
        "HEAD",
        normalize_target("https://example.com/"),
        "2606:2800:220:1:248:1893:25c8:1946",
    )

    assert requests[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert str(requests[0].url).startswith("https://[2606:2800:220:1:248:1893:25c8:1946]/")
    assert requests[0].headers["host"] == "example.com"
    assert requests[0].extensions["sni_hostname"] == "example.com"


async def test_httpcore_connects_to_pinned_ipv6_with_original_tls_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stream = RecordingNetworkStream()
    connect_calls: list[tuple[str, int]] = []

    async def connect_tcp(
        backend: AutoBackend,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore interface
        local_address: str | None = None,
        socket_options: object | None = None,
    ) -> AsyncNetworkStream:
        connect_calls.append((host, port))
        return stream

    monkeypatch.setattr(AutoBackend, "connect_tcp", connect_tcp)
    transport = PinnedAddressTransport(timeout_seconds=1, user_agent="test-agent")

    await transport.fetch(
        "HEAD",
        normalize_target("https://example.com/test"),
        "2606:2800:220:1:248:1893:25c8:1946",
    )

    request_bytes = b"".join(stream.writes).lower()
    assert connect_calls == [("2606:2800:220:1:248:1893:25c8:1946", 443)]
    assert b"host: example.com\r\n" in request_bytes
    assert stream.server_hostname == "example.com"
    assert stream.ssl_context is not None
    assert stream.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert stream.ssl_context.check_hostname


async def test_tls_error_is_typed_without_sensitive_details() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        try:
            raise ssl.SSLCertVerificationError("internal certificate detail")
        except ssl.SSLError as cause:
            raise httpx.ConnectError("internal endpoint detail", request=request) from cause

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    with pytest.raises(NetworkInspectionError) as error:
        await transport.fetch(
            "HEAD",
            normalize_target("https://example.com/"),
            "93.184.216.34",
        )

    assert error.value.code is NetworkErrorCode.TLS_ERROR
    assert "internal" not in str(error.value)


async def test_connect_timeout_is_typed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("internal endpoint detail", request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    with pytest.raises(NetworkInspectionError) as error:
        await transport.fetch(
            "HEAD",
            normalize_target("https://example.com/"),
            "93.184.216.34",
        )

    assert error.value.code is NetworkErrorCode.CONNECT_TIMEOUT
    assert "internal" not in str(error.value)


async def test_read_timeout_is_typed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("internal endpoint detail", request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    with pytest.raises(NetworkInspectionError) as error:
        await transport.fetch(
            "HEAD",
            normalize_target("https://example.com/"),
            "93.184.216.34",
        )

    assert error.value.code is NetworkErrorCode.REQUEST_TIMEOUT
    assert "internal" not in str(error.value)


async def test_fragment_is_not_sent_to_transport() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )

    await transport.fetch(
        "HEAD",
        normalize_target("https://example.com/path#secret"),
        "93.184.216.34",
    )

    assert requests[0].url.fragment == ""
    assert b"#" not in requests[0].url.raw_path
