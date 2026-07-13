"""Canonical, semantics-preserving URL normalization for lexical and network use."""

import hashlib
import ipaddress
import unicodedata
from dataclasses import dataclass

import httpx
import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_DEFAULT_PORTS = {"http": 80, "https": 443}


class URLNormalizationError(ValueError):
    """Raised when an input cannot safely produce an HTTP(S) URL."""


@dataclass(frozen=True, slots=True)
class NormalizedUrl:
    """Immutable canonical URL plus deterministic host metadata."""

    original_url: str
    normalized_url: str
    url_sha256: str
    scheme: str
    hostname: str
    port: int
    subdomain: str
    registrable_domain: str
    public_suffix: str
    is_ip_literal: bool
    had_fragment: bool


def _contains_control_characters(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _host_metadata(hostname: str) -> tuple[str, str, str, bool]:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        extracted = _EXTRACT(hostname)
        registrable_domain = ".".join(part for part in (extracted.domain, extracted.suffix) if part)
        return extracted.subdomain, registrable_domain, extracted.suffix, False
    return "", hostname, "", True


def normalize_url(value: str, *, max_length: int = 2048) -> NormalizedUrl:
    """Return a stable HTTP(S) representation without reordering query data."""

    if _contains_control_characters(value):
        raise URLNormalizationError("URL contains control characters.")

    stripped = value.strip()
    if not stripped:
        raise URLNormalizationError("URL is empty.")
    if len(stripped) > max_length:
        raise URLNormalizationError("URL exceeds the configured maximum length.")

    try:
        parsed = httpx.URL(stripped)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise URLNormalizationError("Only HTTP and HTTPS URLs are supported.")
        if not parsed.raw_host:
            raise URLNormalizationError("URL hostname is required.")
        if parsed.username or parsed.password:
            raise URLNormalizationError("Embedded URL credentials are not allowed.")

        hostname = parsed.raw_host.decode("ascii").lower()
        parsed_port = parsed.port
        port = _DEFAULT_PORTS[scheme] if parsed_port is None else parsed_port
        if not 1 <= port <= 65535:
            raise URLNormalizationError("URL port is outside the valid range.")
    except (httpx.InvalidURL, UnicodeError, ValueError) as exc:
        if isinstance(exc, URLNormalizationError):
            raise
        raise URLNormalizationError("URL has an invalid format.") from exc

    without_fragment = parsed.copy_with(fragment=None)
    if port == _DEFAULT_PORTS[scheme]:
        without_fragment = without_fragment.copy_with(port=None)
    normalized_url = str(without_fragment)
    subdomain, registrable_domain, public_suffix, is_ip_literal = _host_metadata(hostname)

    return NormalizedUrl(
        original_url=value,
        normalized_url=normalized_url,
        url_sha256=hashlib.sha256(normalized_url.encode("utf-8")).hexdigest(),
        scheme=scheme,
        hostname=hostname,
        port=port,
        subdomain=subdomain,
        registrable_domain=registrable_domain,
        public_suffix=public_suffix,
        is_ip_literal=is_ip_literal,
        had_fragment="#" in stripped,
    )


class URLNormalizer:
    """Configured normalizer suitable for dependency injection."""

    def __init__(self, *, max_length: int) -> None:
        self._max_length = max_length

    def normalize(self, value: str) -> NormalizedUrl:
        """Normalize one input using the configured length boundary."""

        return normalize_url(value, max_length=self._max_length)
