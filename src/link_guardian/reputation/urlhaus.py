"""URLhaus URL lookup adapter with bounded, privacy-conscious response handling."""

import json
import logging
import re
from enum import StrEnum
from time import perf_counter
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from link_guardian.domain.models import ReputationResult, ReputationStatus
from link_guardian.observability.metrics import observe_reputation_request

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

        started = perf_counter()
        status_code: int | None = None
        try:
            async with self._client.stream(
                "POST",
                self._api_url,
                headers={"Auth-Key": self._auth_key},
                data={"url": url},
                follow_redirects=False,
            ) as response:
                status_code = response.status_code
                status_error = self._http_status_error(status_code)
                if status_error is not None:
                    return self._failed(status_error, started, status_code=status_code)
                body = await self._read_bounded_body(response)
        except httpx.ConnectTimeout:
            return self._failed(_ProviderErrorCode.CONNECT_TIMEOUT, started)
        except httpx.ReadTimeout:
            return self._failed(_ProviderErrorCode.READ_TIMEOUT, started, status_code=status_code)
        except httpx.WriteTimeout:
            return self._failed(_ProviderErrorCode.WRITE_TIMEOUT, started)
        except httpx.PoolTimeout:
            return self._failed(_ProviderErrorCode.POOL_TIMEOUT, started)
        except httpx.ConnectError:
            return self._failed(_ProviderErrorCode.CONNECTION_ERROR, started)
        except httpx.TransportError:
            return self._failed(_ProviderErrorCode.TRANSPORT_ERROR, started)
        except _ResponseTooLargeError:
            return self._failed(
                _ProviderErrorCode.RESPONSE_TOO_LARGE,
                started,
                status_code=status_code,
            )

        try:
            payload = json.loads(body)
            parsed = _URLhausResponse.model_validate(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValidationError):
            return self._failed(
                _ProviderErrorCode.MALFORMED_RESPONSE,
                started,
                status_code=status_code,
            )
        result, error = self._map_response(parsed)
        if error is not None:
            return self._failed(error, started, status_code=status_code)
        return self._completed(result, started, status_code=status_code)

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

    @staticmethod
    def _http_status_error(status_code: int) -> _ProviderErrorCode | None:
        if status_code == 200:
            return None
        if status_code in {401, 403}:
            return _ProviderErrorCode.AUTHENTICATION_FAILED
        if status_code == 429:
            return _ProviderErrorCode.RATE_LIMITED
        if 500 <= status_code <= 599:
            return _ProviderErrorCode.SERVER_ERROR
        return _ProviderErrorCode.UNEXPECTED_HTTP_STATUS

    def _map_response(
        self,
        response: _URLhausResponse,
    ) -> tuple[ReputationResult, _ProviderErrorCode | None]:
        if response.query_status == "ok":
            return (
                ReputationResult(
                    provider=_PROVIDER_NAME,
                    flagged=True,
                    confidence=_FLAGGED_CONFIDENCE,
                    details=self._flagged_details(response),
                    status=ReputationStatus.AVAILABLE,
                ),
                None,
            )
        if response.query_status == "no_results":
            return (
                ReputationResult(
                    provider=_PROVIDER_NAME,
                    flagged=False,
                    confidence=0.0,
                    details="The URL is absent from the available URLhaus results.",
                    status=ReputationStatus.AVAILABLE,
                ),
                None,
            )
        if response.query_status == "invalid_url":
            error = _ProviderErrorCode.INVALID_URL
        elif response.query_status == "http_post_expected":
            error = _ProviderErrorCode.PROTOCOL_FAILURE
        else:
            error = _ProviderErrorCode.UNKNOWN_QUERY_STATUS
        return self._unavailable(error), error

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
    def _unavailable(code: _ProviderErrorCode) -> ReputationResult:
        return ReputationResult(
            provider=_PROVIDER_NAME,
            flagged=False,
            confidence=0.0,
            details=f"URLhaus lookup unavailable ({code.value}).",
            status=ReputationStatus.UNAVAILABLE,
        )

    @staticmethod
    def _completed(
        result: ReputationResult,
        started: float,
        *,
        status_code: int | None,
    ) -> ReputationResult:
        duration = perf_counter() - started
        observe_reputation_request(_PROVIDER_NAME, "success", duration)
        fields: dict[str, object] = {
            "event": "reputation_request_completed",
            "provider": _PROVIDER_NAME,
            "outcome": "success",
            "duration_ms": round(duration * 1000, 3),
        }
        if status_code is not None:
            fields["status_code"] = status_code
        _LOGGER.info("Reputation request completed.", extra=fields)
        return result

    @staticmethod
    def _failed(
        code: _ProviderErrorCode,
        started: float,
        *,
        status_code: int | None = None,
    ) -> ReputationResult:
        duration = perf_counter() - started
        observe_reputation_request(_PROVIDER_NAME, "failure", duration)
        fields: dict[str, object] = {
            "event": "reputation_request_failed",
            "provider": _PROVIDER_NAME,
            "outcome": "failure",
            "duration_ms": round(duration * 1000, 3),
            "error_type": code.value,
        }
        if status_code is not None:
            fields["status_code"] = status_code
        _LOGGER.warning("Reputation request failed.", extra=fields)
        return URLhausReputationProvider._unavailable(code)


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
