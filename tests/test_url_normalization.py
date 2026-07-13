import hashlib

import pytest

from link_guardian.url_normalization import URLNormalizationError, normalize_url


def test_normalizes_regular_https_url_and_domain_metadata() -> None:
    result = normalize_url("https://www.example.com/path")

    assert result.normalized_url == "https://www.example.com/path"
    assert result.hostname == "www.example.com"
    assert result.port == 443
    assert result.subdomain == "www"
    assert result.registrable_domain == "example.com"
    assert result.public_suffix == "com"
    assert not result.is_ip_literal


def test_strips_outer_spaces_and_lowercases_scheme_and_hostname() -> None:
    result = normalize_url("  HTTPS://ExAmPlE.COM/Path  ")

    assert result.original_url == "  HTTPS://ExAmPlE.COM/Path  "
    assert result.normalized_url == "https://example.com/Path"


@pytest.mark.parametrize(
    ("value", "expected", "port"),
    [
        ("http://example.com:80/a", "http://example.com/a", 80),
        ("https://example.com:443/a", "https://example.com/a", 443),
        ("https://example.com:8443/a", "https://example.com:8443/a", 8443),
    ],
)
def test_normalizes_standard_and_nonstandard_ports(
    value: str,
    expected: str,
    port: int,
) -> None:
    result = normalize_url(value)

    assert result.normalized_url == expected
    assert result.port == port


def test_converts_unicode_domain_to_idna() -> None:
    result = normalize_url("https://пример.рф/путь")

    assert result.hostname == "xn--e1afmkfd.xn--p1ai"
    assert result.registrable_domain == "xn--e1afmkfd.xn--p1ai"
    assert result.normalized_url.startswith("https://xn--e1afmkfd.xn--p1ai/")


def test_preserves_existing_punycode_domain() -> None:
    result = normalize_url("https://xn--e1afmkfd.xn--p1ai/")

    assert result.hostname == "xn--e1afmkfd.xn--p1ai"


@pytest.mark.parametrize(
    ("value", "hostname", "network_prefix"),
    [
        ("https://93.184.216.34/a", "93.184.216.34", "https://93.184.216.34/"),
        ("https://[2606:4700:4700::1111]/a", "2606:4700:4700::1111", "https://["),
    ],
)
def test_normalizes_ip_literals(value: str, hostname: str, network_prefix: str) -> None:
    result = normalize_url(value)

    assert result.hostname == hostname
    assert result.is_ip_literal
    assert result.registrable_domain == hostname
    assert result.normalized_url.startswith(network_prefix)


def test_preserves_query_order_and_duplicate_parameters() -> None:
    result = normalize_url("https://example.com/?b=2&a=1&a=3&blank=")

    assert result.normalized_url == "https://example.com/?b=2&a=1&a=3&blank="


def test_does_not_decode_query_data_or_change_its_meaning() -> None:
    result = normalize_url("https://example.com/?next=%2Fadmin&q=a+b&q=a%20b")

    assert result.normalized_url == "https://example.com/?next=%2Fadmin&q=a+b&q=a%20b"


def test_removes_fragment_but_records_its_presence() -> None:
    result = normalize_url("https://example.com/path?a=1#private-fragment")

    assert result.normalized_url == "https://example.com/path?a=1"
    assert result.had_fragment


@pytest.mark.parametrize(
    "value",
    [
        "https://user:password@example.com/",
        "https://user@example.com/",
    ],
)
def test_rejects_credentials(value: str) -> None:
    with pytest.raises(URLNormalizationError):
        normalize_url(value)


@pytest.mark.parametrize(
    "value",
    ["https://example.com:abc/", "https://example.com:0/", "https://example.com:70000/"],
)
def test_rejects_malformed_port(value: str) -> None:
    with pytest.raises(URLNormalizationError):
        normalize_url(value)


@pytest.mark.parametrize(
    "value",
    ["https://example.com/\npath", "https://example.com/\tpath", "https://example.com/\x00"],
)
def test_rejects_control_characters(value: str) -> None:
    with pytest.raises(URLNormalizationError):
        normalize_url(value)


@pytest.mark.parametrize("value", ["https:///path", "https://", "http:path"])
def test_rejects_empty_hostname(value: str) -> None:
    with pytest.raises(URLNormalizationError):
        normalize_url(value)


@pytest.mark.parametrize(
    "value",
    ["ftp://example.com/", "file:///tmp/item", "javascript:alert(1)"],
)
def test_rejects_non_http_schemes(value: str) -> None:
    with pytest.raises(URLNormalizationError):
        normalize_url(value)


def test_enforces_maximum_length_boundary() -> None:
    prefix = "https://example.com/"
    at_limit = prefix + "a" * (64 - len(prefix))
    over_limit = at_limit + "a"

    assert len(normalize_url(at_limit, max_length=64).normalized_url) == 64
    with pytest.raises(URLNormalizationError):
        normalize_url(over_limit, max_length=64)


def test_sha256_is_stable_and_uses_normalized_url() -> None:
    first = normalize_url(" HTTPS://EXAMPLE.COM:443/path#one ")
    second = normalize_url("https://example.com/path#two")
    expected = hashlib.sha256(b"https://example.com/path").hexdigest()

    assert first.url_sha256 == second.url_sha256 == expected


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com/",
        "HTTP://EXAMPLE.COM:80/a?x=1&x=2",
        "https://пример.рф/путь?q=%2Fvalue#fragment",
        "https://[2606:4700:4700::1111]/?next=https%3A%2F%2Fexample.com",
    ],
)
def test_normalization_is_idempotent_and_preserves_query(value: str) -> None:
    first = normalize_url(value)
    second = normalize_url(first.normalized_url)

    assert second.normalized_url == first.normalized_url
    assert second.url_sha256 == first.url_sha256
    assert second.normalized_url.partition("?")[2] == first.normalized_url.partition("?")[2]
    assert "#" not in first.normalized_url
