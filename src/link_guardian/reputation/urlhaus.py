"""URLhaus URL lookup adapter with bounded, privacy-conscious response handling."""

import json
import logging
import re
from enum import StrEnum
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from link_guardian.domain.models import ReputationResult, ReputationStatus

_LOGGER = logging.getLogger(__name__)
_PROVIDER_NAME = "urlhaus"
_DEFAULT_RESPONSE_LIMIT_BYTES = 64 * 1024
_FLAGGED_CONFIDENCE = 0.9


class _ProviderErrorCode(StrEnum):
    CONNECT_TIMEOUT = "connect_timeout"
    READ_TIMEOUT = "read_timeout"
    WRITE_TIMEOUT = "write_timeout"
    POOL_TIMEOUT = "pool_timeout"
    CONNECTION_ERROR = "connection_error"
    TRANSPORT_ERROR = "transport_error"
    AUTHENTICATION_FAILED = "authentication_failed"
    RATE_LIMITED = "rate_limited"
    SERVER_ERROR = "server_error"
    UNEXPECTED_HTTP_STATUS = "unexpected_http_status"
    RESPONSE_TOO_LARGE = "response_too_large"
    MALFORMED_RESPONSE = "malformed_response"
    INVALID_URL = "invalid_url"
    PROTOCOL_FAILURE = "protocol_failure"
    UNKNOWN_QUERY_STATUS = "unknown_query_status"


class _URLhausResponse(BaseModel):
    """Validated allowlist of fields consumed from an URLhaus URL lookup response."""

    model_config = ConfigDict(extra="ignore", strict=True)

    query_status: str = Field(min_length=1, max_length=64)
    threat: str | None = Field(default=None, max_length=80)
    url_status: str | None = Field(default=None, max_length=40)
    id: str | int | None = None
    urlhaus_reference: str | None = Field(default=None, max_length=300)
    tags: list[str] | None = Field(default=None, max_length=50)


class URLhausReputationProvider:
    """Query the fixed URLhaus endpoint for one already-normalized URL.

    A matching URLhaus record receives a conservative confidence of 0.9: the record is
    strong malware-distribution evidence, but it does not prove current reachability and
    URLhaus is not a universal phishing detector.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        auth_key: str,
        api_url: str,
        response_limit_bytes: int = _DEFAULT_RESPONSE_LIMIT_BYTES,
    ) -> None:
        if not auth_key.strip():
            raise ValueError("URLhaus Auth-Key must not be empty.")
        if response_limit_bytes <= 0:
            raise ValueError("URLhaus response limit must be positive.")
        self._client = client
        self._auth_key = auth_key
        self._api_url = api_url
        self._response_limit_bytes = response_limit_bytes

    async def check(self, url: str) -> ReputationResult:
        """Map one URLhaus API response to the provider-neutral domain contract."""

        try:
            async with self._client.stream(
                "POST",
                self._api_url,
                headers={"Auth-Key": self._auth_key},
                data={"url": url},
                follow_redirects=False,
            ) as response:
                status_result = self._http_status_result(response.status_code)
                if status_result is not None:
                    return status_result
                body = await self._read_bounded_body(response)
        except httpx.ConnectTimeout:
            return self._unavailable(_ProviderErrorCode.CONNECT_TIMEOUT)
        except httpx.ReadTimeout:
            return self._unavailable(_ProviderErrorCode.READ_TIMEOUT)
        except httpx.WriteTimeout:
            return self._unavailable(_ProviderErrorCode.WRITE_TIMEOUT)
        except httpx.PoolTimeout:
            return self._unavailable(_ProviderErrorCode.POOL_TIMEOUT)
        except httpx.ConnectError:
            return self._unavailable(_ProviderErrorCode.CONNECTION_ERROR)
        except httpx.TransportError:
            return self._unavailable(_ProviderErrorCode.TRANSPORT_ERROR)
        except _ResponseTooLargeError:
            return self._unavailable(_ProviderErrorCode.RESPONSE_TOO_LARGE)

        try:
            payload = json.loads(body)
            parsed = _URLhausResponse.model_validate(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValidationError):
            return self._unavailable(_ProviderErrorCode.MALFORMED_RESPONSE)
        return self._map_response(parsed)

    async def _read_bounded_body(self, response: httpx.Response) -> bytes:
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                if int(content_length) > self._response_limit_bytes:
                    raise _ResponseTooLargeError
            except ValueError:
                pass

        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > self._response_limit_bytes:
                raise _ResponseTooLargeError
            body.extend(chunk)
        return bytes(body)

    def _http_status_result(self, status_code: int) -> ReputationResult | None:
        if status_code == 200:
            return None
        if status_code in {401, 403}:
            return self._unavailable(
                _ProviderErrorCode.AUTHENTICATION_FAILED,
                http_status=status_code,
            )
        if status_code == 429:
            return self._unavailable(_ProviderErrorCode.RATE_LIMITED, http_status=status_code)
        if 500 <= status_code <= 599:
            return self._unavailable(_ProviderErrorCode.SERVER_ERROR, http_status=status_code)
        return self._unavailable(
            _ProviderErrorCode.UNEXPECTED_HTTP_STATUS,
            http_status=status_code,
        )

    def _map_response(self, response: _URLhausResponse) -> ReputationResult:
        if response.query_status == "ok":
            return ReputationResult(
                provider=_PROVIDER_NAME,
                flagged=True,
                confidence=_FLAGGED_CONFIDENCE,
                details=self._flagged_details(response),
                status=ReputationStatus.AVAILABLE,
            )
        if response.query_status == "no_results":
            return ReputationResult(
                provider=_PROVIDER_NAME,
                flagged=False,
                confidence=0.0,
                details="The URL is absent from the available URLhaus results.",
                status=ReputationStatus.AVAILABLE,
            )
        if response.query_status == "invalid_url":
            return self._unavailable(_ProviderErrorCode.INVALID_URL)
        if response.query_status == "http_post_expected":
            return self._unavailable(_ProviderErrorCode.PROTOCOL_FAILURE)
        return self._unavailable(_ProviderErrorCode.UNKNOWN_QUERY_STATUS)

    @staticmethod
    def _flagged_details(response: _URLhausResponse) -> str:
        attributes: list[str] = []
        if safe_threat := _safe_token(response.threat, 80):
            attributes.append(f"threat={safe_threat}")
        if safe_status := _safe_token(response.url_status, 40):
            attributes.append(f"status={safe_status}")
        if response.id is not None:
            safe_id = _safe_token(str(response.id), 30)
            if safe_id:
                attributes.append(f"entry_id={safe_id}")
        if safe_reference := _safe_urlhaus_reference(response.urlhaus_reference):
            attributes.append(f"reference={safe_reference}")
        safe_tags = [
            tag
            for tag in (_safe_token(item, 32) for item in (response.tags or [])[:5])
            if tag is not None
        ]
        if safe_tags:
            attributes.append(f"tags={','.join(safe_tags)}")
        suffix = f" ({'; '.join(attributes)})" if attributes else ""
        return f"URLhaus reports a known malware-distribution URL{suffix}."

    @staticmethod
    def _unavailable(
        code: _ProviderErrorCode,
        *,
        http_status: int | None = None,
    ) -> ReputationResult:
        if http_status is None:
            _LOGGER.warning("URLhaus provider unavailable: code=%s", code.value)
        else:
            _LOGGER.warning(
                "URLhaus provider unavailable: code=%s http_status=%d",
                code.value,
                http_status,
            )
        return ReputationResult(
            provider=_PROVIDER_NAME,
            flagged=False,
            confidence=0.0,
            details=f"URLhaus lookup unavailable ({code.value}).",
            status=ReputationStatus.UNAVAILABLE,
        )


class _ResponseTooLargeError(Exception):
    """Internal bounded-read sentinel that never includes response content."""


def _safe_token(value: str | None, max_length: int) -> str | None:
    if value is None:
        return None
    candidate = value[:max_length]
    if not candidate or any(
        not (character.isalnum() or character in " ._-") for character in candidate
    ):
        return None
    return candidate


def _safe_urlhaus_reference(value: str | None) -> str | None:
    if value is None:
        return None
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc != "urlhaus.abuse.ch"
        or parsed.query
        or parsed.fragment
        or re.fullmatch(r"/url/[0-9]+/?", parsed.path) is None
    ):
        return None
    return value
