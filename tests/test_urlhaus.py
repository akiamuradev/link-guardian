import json
import logging
from collections.abc import AsyncIterator, Callable
from urllib.parse import parse_qs

import httpx
import pytest
from pytest import MonkeyPatch

from link_guardian.domain.models import ReputationStatus
from link_guardian.reputation.urlhaus import URLhausReputationProvider

_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
_AUTH_KEY = "unit-test-auth-key"
_SAFE_URL = "https://example.test/download?token=sensitive-value"


def _provider(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    response_limit_bytes: int = 64 * 1024,
) -> tuple[URLhausReputationProvider, httpx.AsyncClient]:
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    )
    provider = URLhausReputationProvider(
        client,
        auth_key=_AUTH_KEY,
        api_url=_ENDPOINT,
        response_limit_bytes=response_limit_bytes,
    )
    return provider, client


def _json_response(payload: object, status_code: int = 200) -> httpx.Response:
    return httpx.Response(status_code, json=payload)


async def test_request_uses_exact_post_form_contract_without_credentials() -> None:
    observed: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(request)
        return _json_response({"query_status": "no_results"})

    provider, client = _provider(handler)
    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.AVAILABLE
    assert len(observed) == 1
    request = observed[0]
    assert request.method == "POST"
    assert str(request.url) == _ENDPOINT
    assert request.headers["Auth-Key"] == _AUTH_KEY
    assert request.headers["Content-Type"].startswith("application/x-www-form-urlencoded")
    assert "Auth-Key" not in request.url.query.decode()
    assert _AUTH_KEY.encode() not in request.content
    assert parse_qs(request.content.decode()) == {"url": [_SAFE_URL]}
    assert "Authorization" not in request.headers
    assert "Cookie" not in request.headers


async def test_ok_maps_allowlisted_metadata_and_ignores_payloads() -> None:
    raw_payload_secret = "payload-secret-that-must-not-escape"  # noqa: S105
    response = {
        "query_status": "ok",
        "threat": "malware_download",
        "url_status": "online",
        "id": "12345",
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/12345/",
        "tags": ["test-tag", "second"],
        "url": _SAFE_URL,
        "payloads": [
            {
                "filename": raw_payload_secret,
                "response_md5": "not-a-real-hash",
                "urlhaus_download": "https://example.test/payload",
            }
        ],
    }
    provider, client = _provider(lambda request: _json_response(response))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.provider == "urlhaus"
    assert result.flagged
    assert result.confidence == 0.9
    assert result.status is ReputationStatus.AVAILABLE
    assert result.details is not None
    assert "malware-distribution" in result.details
    assert "entry_id=12345" in result.details
    assert raw_payload_secret not in result.details
    assert _SAFE_URL not in result.details
    assert _AUTH_KEY not in result.details


async def test_no_results_is_neutral_and_does_not_claim_safety() -> None:
    provider, client = _provider(
        lambda request: _json_response({"query_status": "no_results", "new_field": "ignored"})
    )

    async with client:
        result = await provider.check(_SAFE_URL)

    assert not result.flagged
    assert result.confidence == 0
    assert result.status is ReputationStatus.AVAILABLE
    assert result.details is not None
    assert "absent" in result.details
    forbidden_claims = ("safe", "clean", "trusted", "harmless")
    assert all(word not in result.details.lower() for word in forbidden_claims)


@pytest.mark.parametrize(
    ("query_status", "expected_code"),
    [
        ("invalid_url", "invalid_url"),
        ("http_post_expected", "protocol_failure"),
        ("future_status", "unknown_query_status"),
    ],
)
async def test_non_authoritative_query_status_is_unavailable(
    query_status: str,
    expected_code: str,
) -> None:
    provider, client = _provider(lambda request: _json_response({"query_status": query_status}))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert not result.flagged
    assert result.confidence == 0
    assert result.details is not None
    assert expected_code in result.details


@pytest.mark.parametrize(
    ("status_code", "expected_code"),
    [
        (401, "authentication_failed"),
        (403, "authentication_failed"),
        (429, "rate_limited"),
        (500, "server_error"),
        (503, "server_error"),
        (302, "unexpected_http_status"),
        (418, "unexpected_http_status"),
    ],
)
async def test_http_errors_are_unavailable_without_retry(
    status_code: int,
    expected_code: str,
) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(status_code, headers={"Location": "https://example.test/other"})

    provider, client = _provider(handler)
    async with client:
        result = await provider.check(_SAFE_URL)

    assert requests == 1
    assert result.status is ReputationStatus.UNAVAILABLE
    assert not result.flagged
    assert result.details is not None
    assert expected_code in result.details


@pytest.mark.parametrize(
    ("error_type", "expected_code"),
    [
        (httpx.ConnectTimeout, "connect_timeout"),
        (httpx.ReadTimeout, "read_timeout"),
        (httpx.WriteTimeout, "write_timeout"),
        (httpx.PoolTimeout, "pool_timeout"),
        (httpx.ConnectError, "connection_error"),
    ],
)
async def test_transport_errors_are_typed_unavailable(
    error_type: type[httpx.TransportError],
    expected_code: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise error_type("synthetic transport failure", request=request)

    provider, client = _provider(handler)
    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert result.details is not None
    assert expected_code in result.details


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"not-json"),
        _json_response([]),
        _json_response({}),
        _json_response({"query_status": 123}),
        _json_response({"query_status": "ok", "tags": "not-a-list"}),
    ],
)
async def test_malformed_response_contract_is_unavailable(response: httpx.Response) -> None:
    provider, client = _provider(lambda request: response)

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert not result.flagged
    assert result.details == "URLhaus lookup unavailable (malformed_response)."


class _ChunkedStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


class _ReadTimeoutStream(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"query_status":'
        raise httpx.ReadTimeout("synthetic read timeout")


async def test_streamed_response_body_is_bounded_without_content_length() -> None:
    stream = _ChunkedStream([b'{"query_status":"no_results",', b'"padding":"1234567890"}'])
    provider, client = _provider(
        lambda request: httpx.Response(200, stream=stream),
        response_limit_bytes=32,
    )

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert result.details == "URLhaus lookup unavailable (response_too_large)."


async def test_content_length_over_limit_is_rejected_before_body_read() -> None:
    provider, client = _provider(
        lambda request: httpx.Response(
            200,
            headers={"Content-Length": "1000"},
            content=b'{"query_status":"no_results"}',
        ),
        response_limit_bytes=64,
    )

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert result.details == "URLhaus lookup unavailable (response_too_large)."


async def test_read_timeout_while_streaming_response_is_unavailable() -> None:
    provider, client = _provider(lambda request: httpx.Response(200, stream=_ReadTimeoutStream()))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert result.details == "URLhaus lookup unavailable (read_timeout)."


@pytest.mark.parametrize("failure", ["DNS resolution failed", "TLS certificate failed"])
async def test_dns_and_tls_connect_failures_are_safely_normalized(failure: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(failure, request=request)

    provider, client = _provider(handler)
    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.status is ReputationStatus.UNAVAILABLE
    assert result.details == "URLhaus lookup unavailable (connection_error)."


async def test_untrusted_reference_with_query_is_not_exposed() -> None:
    response = {
        "query_status": "ok",
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/?token=sensitive",
    }
    provider, client = _provider(lambda request: _json_response(response))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.details is not None
    assert "token" not in result.details
    assert "sensitive" not in result.details


async def test_logs_never_include_auth_key_url_or_response_body(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: MonkeyPatch,
) -> None:
    response_secret = "response-body-secret"  # noqa: S105
    provider, client = _provider(
        lambda request: httpx.Response(500, content=response_secret.encode())
    )

    provider_logger = logging.getLogger("link_guardian.reputation.urlhaus")
    monkeypatch.setattr(provider_logger, "disabled", False)
    monkeypatch.setattr(provider_logger, "propagate", False)
    provider_logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.WARNING, logger=provider_logger.name):
            async with client:
                result = await provider.check(_SAFE_URL)
    finally:
        provider_logger.removeHandler(caplog.handler)

    assert result.status is ReputationStatus.UNAVAILABLE
    logs = caplog.text
    assert any(getattr(record, "error_type", None) == "server_error" for record in caplog.records)
    assert _AUTH_KEY not in logs
    assert _SAFE_URL not in logs
    assert "sensitive-value" not in logs
    assert response_secret not in logs


async def test_additional_response_fields_are_ignored() -> None:
    response = {
        "query_status": "ok",
        "threat": "malware_download",
        "unexpected": {"deep": ["value"]},
    }
    provider, client = _provider(lambda request: _json_response(response))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.flagged
    assert result.status is ReputationStatus.AVAILABLE


async def test_response_json_is_never_returned_as_raw_details() -> None:
    raw_marker = "raw-response-marker"
    response = {
        "query_status": "ok",
        "threat": "malware_download",
        "reporter": raw_marker,
        "payloads": [{"filename": raw_marker}],
    }
    provider, client = _provider(lambda request: _json_response(response))

    async with client:
        result = await provider.check(_SAFE_URL)

    assert result.details is not None
    assert raw_marker not in result.details
    assert json.dumps(response) not in result.details
