from collections.abc import AsyncIterator, Sequence

import httpx
import pytest

from link_guardian.network.client import SafeURLClient
from link_guardian.network.dns_guard import DNSGuard, UnsafeTargetError
from link_guardian.network.errors import NetworkErrorCode, NetworkInspectionError
from link_guardian.network.target import SafeTarget
from link_guardian.network.transport import PinnedAddressTransport, ResponseMetadata
from link_guardian.url_normalization import NormalizedUrl, URLNormalizer


class RecordingResolver:
    def __init__(self, mapping: dict[str, list[Sequence[str]]]) -> None:
        self.mapping = mapping
        self.calls: list[str] = []

    async def resolve(self, hostname: str) -> Sequence[str]:
        self.calls.append(hostname)
        responses = self.mapping[hostname]
        return responses.pop(0) if len(responses) > 1 else responses[0]


class CountingNormalizer(URLNormalizer):
    def __init__(self) -> None:
        super().__init__(max_length=2048)
        self.calls: list[str] = []

    def normalize(self, value: str) -> NormalizedUrl:
        self.calls.append(value)
        return super().normalize(value)


class RecordingTransport:
    def __init__(self, responses: list[ResponseMetadata]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, SafeTarget, str]] = []

    async def fetch(self, method: str, target: SafeTarget, pinned_ip: str) -> ResponseMetadata:
        self.calls.append((method, target, pinned_ip))
        return self.responses.pop(0)


class FailingTransport:
    def __init__(self, error: NetworkInspectionError) -> None:
        self.error = error
        self.calls: list[tuple[str, SafeTarget, str]] = []

    async def fetch(self, method: str, target: SafeTarget, pinned_ip: str) -> ResponseMetadata:
        self.calls.append((method, target, pinned_ip))
        raise self.error


class BodyMustNotBeRead(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        raise AssertionError("Response body was consumed.")
        yield b""  # pragma: no cover

    async def aclose(self) -> None:
        return None


async def test_redirect_is_normalized_resolved_and_pinned_separately() -> None:
    resolver = RecordingResolver(
        {
            "example.com": [["93.184.216.34"]],
            "redirect.example.net": [["192.0.43.8"]],
        }
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(
                302,
                headers={"Location": "https://redirect.example.net/end"},
                request=request,
            )
        return httpx.Response(200, request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    result = await client.inspect("https://EXAMPLE.com/start")

    assert resolver.calls == ["example.com", "redirect.example.net"]
    assert [request.url.host for request in requests] == ["93.184.216.34", "192.0.43.8"]
    assert [request.headers["host"] for request in requests] == [
        "example.com",
        "redirect.example.net",
    ]
    assert [request.extensions["sni_hostname"] for request in requests] == [
        "example.com",
        "redirect.example.net",
    ]
    assert result.final_url == "https://redirect.example.net/end"
    assert len(result.redirect_chain) == 1


async def test_pre_normalized_initial_url_is_reused_and_redirect_is_normalized_once() -> None:
    normalizer = CountingNormalizer()
    initial = normalizer.normalize("HTTPS://EXAMPLE.COM/start?b=2&a=1")
    normalizer.calls.clear()
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport(
        [ResponseMetadata(302, "/end?x=1&x=2"), ResponseMetadata(200, None)]
    )
    client = SafeURLClient(
        transport,
        DNSGuard(resolver),
        max_redirects=3,
        normalizer=normalizer,
    )

    result = await client.inspect(initial)

    assert normalizer.calls == ["https://example.com/end?x=1&x=2"]
    assert transport.calls[0][1].url == initial.normalized_url
    assert result.final_url == "https://example.com/end?x=1&x=2"


async def test_redirect_to_private_host_is_blocked_before_transport() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(302, "http://127.0.0.1/admin")])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(UnsafeTargetError) as error:
        await client.inspect("https://example.com/start")

    assert error.value.code is NetworkErrorCode.UNSAFE_ADDRESS
    assert resolver.calls == ["example.com"]
    assert len(transport.calls) == 1


async def test_dns_rebinding_cannot_change_the_pinned_connection_address() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"], ["127.0.0.1"]]})
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert resolver.calls == ["example.com"]
    assert [request.url.host for request in requests] == ["93.184.216.34"]
    assert all(request.url.host != "127.0.0.1" for request in requests)


@pytest.mark.parametrize("addresses", [["127.0.0.1"], ["93.184.216.34", "127.0.0.1"]])
async def test_unsafe_dns_answer_never_creates_transport_request(
    addresses: Sequence[str],
) -> None:
    resolver = RecordingResolver({"example.com": [addresses]})
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(UnsafeTargetError) as error:
        await client.inspect("https://example.com/")

    assert error.value.code is NetworkErrorCode.UNSAFE_ADDRESS
    assert requests == []


async def test_head_405_falls_back_to_streaming_get_with_new_dns_check() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"], ["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(405, None), ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert resolver.calls == ["example.com", "example.com"]
    assert [call[0] for call in transport.calls] == ["HEAD", "GET"]


async def test_head_405_streaming_get_does_not_read_body() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.method == "HEAD":
            return httpx.Response(405, request=request)
        return httpx.Response(200, stream=BodyMustNotBeRead(), request=request)

    transport = PinnedAddressTransport(
        timeout_seconds=1,
        user_agent="test-agent",
        transport_factory=lambda context: httpx.MockTransport(handler),
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert methods == ["HEAD", "GET"]


async def test_head_501_falls_back_to_streaming_get_with_new_dns_check() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"], ["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(501, None), ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert resolver.calls == ["example.com", "example.com"]
    assert [call[0] for call in transport.calls] == ["HEAD", "GET"]


async def test_get_fallback_redirect_is_revalidated() -> None:
    resolver = RecordingResolver(
        {
            "example.com": [["93.184.216.34"], ["93.184.216.34"]],
            "redirect.example.net": [["192.0.43.8"]],
        }
    )
    transport = RecordingTransport(
        [
            ResponseMetadata(405, None),
            ResponseMetadata(302, "https://redirect.example.net/end"),
            ResponseMetadata(200, None),
        ]
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    result = await client.inspect("https://example.com/")

    assert resolver.calls == ["example.com", "example.com", "redirect.example.net"]
    assert [call[0] for call in transport.calls] == ["HEAD", "GET", "HEAD"]
    assert [call[2] for call in transport.calls] == [
        "93.184.216.34",
        "93.184.216.34",
        "192.0.43.8",
    ]
    assert result.final_url == "https://redirect.example.net/end"


async def test_redirect_loop_remains_blocked() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(302, "/start")])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://example.com/start")

    assert error.value.code is NetworkErrorCode.REDIRECT_LOOP


async def test_two_node_redirect_loop_is_typed_and_stops_before_reconnect() -> None:
    resolver = RecordingResolver(
        {
            "a.example": [["93.184.216.34"]],
            "b.example": [["93.184.216.35"]],
        }
    )
    transport = RecordingTransport(
        [
            ResponseMetadata(302, "https://b.example/"),
            ResponseMetadata(302, "https://a.example/"),
        ]
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=5)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://a.example/")

    assert error.value.code is NetworkErrorCode.REDIRECT_LOOP
    assert resolver.calls == ["a.example", "b.example"]
    assert len(transport.calls) == 2


async def test_redirect_limit_remains_enforced() -> None:
    resolver = RecordingResolver(
        {
            "example.com": [["93.184.216.34"]],
            "www.iana.org": [["192.0.43.8"]],
        }
    )
    transport = RecordingTransport(
        [
            ResponseMetadata(302, "https://www.iana.org/one"),
            ResponseMetadata(302, "https://example.com/two"),
        ]
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=1)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://example.com/start")

    assert error.value.code is NetworkErrorCode.REDIRECT_LIMIT


async def test_redirect_limit_stops_at_exact_request_boundary() -> None:
    resolver = RecordingResolver(
        {
            "a.example": [["93.184.216.34"]],
            "b.example": [["93.184.216.35"]],
            "c.example": [["93.184.216.36"]],
        }
    )
    transport = RecordingTransport(
        [
            ResponseMetadata(302, "https://b.example/"),
            ResponseMetadata(302, "https://c.example/"),
            ResponseMetadata(302, "https://d.example/"),
        ]
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=2)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://a.example/")

    assert error.value.code is NetworkErrorCode.REDIRECT_LIMIT
    assert resolver.calls == ["a.example", "b.example", "c.example"]
    assert len(transport.calls) == 3


@pytest.mark.parametrize(
    "location",
    [
        "http://[::1",
        "file:///etc/passwd",
        "https://example.com/\r\nadmin",
    ],
)
async def test_invalid_redirect_location_is_typed_and_never_connected(location: str) -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(302, location)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://example.com/start")

    assert error.value.code is NetworkErrorCode.INVALID_URL
    assert resolver.calls == ["example.com"]
    assert len(transport.calls) == 1


async def test_empty_redirect_location_is_not_followed() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(302, "")])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    result = await client.inspect("https://example.com/start")

    assert result.final_url == "https://example.com/start"
    assert result.redirect_chain == []
    assert len(transport.calls) == 1


async def test_relative_redirect_is_resolved_against_current_url() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(302, "/login"), ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    result = await client.inspect("https://example.com/account/start")

    assert result.final_url == "https://example.com/login"
    assert [call[1].url for call in transport.calls] == [
        "https://example.com/account/start",
        "https://example.com/login",
    ]


async def test_https_to_http_redirect_follows_current_policy_and_is_observable() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport(
        [ResponseMetadata(302, "http://example.com/end"), ResponseMetadata(200, None)]
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    result = await client.inspect("https://example.com/start")

    assert result.final_url == "http://example.com/end"
    assert [str(hop.url) for hop in result.redirect_chain] == ["https://example.com/start"]
    assert resolver.calls == ["example.com", "example.com"]


async def test_allowed_nonstandard_port_reaches_transport() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com:8443/test")

    assert transport.calls[0][1].port == 8443
    assert transport.calls[0][1].host_header == "example.com:8443"


async def test_forbidden_port_is_rejected_before_dns_or_transport() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://example.com:22/")

    assert error.value.code is NetworkErrorCode.PORT_BLOCKED
    assert resolver.calls == []
    assert transport.calls == []


async def test_multiple_public_addresses_use_sorted_first_address_only() -> None:
    resolver = RecordingResolver(
        {"example.com": [["93.184.216.35", "2606:4700:4700::1111", "93.184.216.34"]]}
    )
    transport = RecordingTransport([ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert [call[2] for call in transport.calls] == ["93.184.216.34"]


async def test_public_ipv4_mapped_ipv6_can_be_selected_for_transport() -> None:
    resolver = RecordingResolver({"example.com": [["::ffff:93.184.216.34"]]})
    transport = RecordingTransport([ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/")

    assert [call[2] for call in transport.calls] == ["::ffff:93.184.216.34"]


async def test_first_address_failure_does_not_fall_back_under_current_policy() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.35", "93.184.216.34"]]})
    transport = FailingTransport(
        NetworkInspectionError(NetworkErrorCode.CONNECT_ERROR, "Connection failed.")
    )
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://example.com/")

    assert error.value.code is NetworkErrorCode.CONNECT_ERROR
    assert [call[2] for call in transport.calls] == ["93.184.216.34"]


async def test_same_hostname_redirect_performs_new_dns_validation() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"], ["93.184.216.35"]]})
    transport = RecordingTransport([ResponseMetadata(302, "/next"), ResponseMetadata(200, None)])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    await client.inspect("https://example.com/start")

    assert resolver.calls == ["example.com", "example.com"]
    assert [call[2] for call in transport.calls] == ["93.184.216.34", "93.184.216.35"]


async def test_url_credentials_are_rejected_before_dns_or_transport() -> None:
    resolver = RecordingResolver({"example.com": [["93.184.216.34"]]})
    transport = RecordingTransport([])
    client = SafeURLClient(transport, DNSGuard(resolver), max_redirects=3)

    with pytest.raises(NetworkInspectionError) as error:
        await client.inspect("https://user:password@example.com/")

    assert error.value.code is NetworkErrorCode.INVALID_URL
    assert resolver.calls == []
    assert transport.calls == []
