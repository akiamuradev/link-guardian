import pytest

from link_guardian.network.errors import NetworkErrorCode, UnsafeTargetError
from link_guardian.network.target import normalize_target, safe_target_from_normalized
from link_guardian.url_normalization import normalize_url


def test_normalizes_hostname_and_preserves_allowed_nonstandard_port() -> None:
    target = normalize_target("HTTPS://ExAmPlE.COM:8443/a/../b#fragment")

    assert target.url == "https://example.com:8443/b"
    assert target.hostname == "example.com"
    assert target.port == 8443
    assert target.host_header == "example.com:8443"


def test_rejects_disallowed_port_before_network_access() -> None:
    with pytest.raises(UnsafeTargetError) as error:
        normalize_target("https://example.com:22/")

    assert error.value.code is NetworkErrorCode.PORT_BLOCKED


def test_rejects_embedded_credentials() -> None:
    with pytest.raises(UnsafeTargetError):
        normalize_target("https://user:secret@example.com/")


def test_safe_target_uses_shared_normalized_url_without_changing_query_or_idna() -> None:
    normalized = normalize_url("HTTPS://xn--e1afmkfd.xn--p1ai:8443/path?b=2&a=1&a=3#fragment")

    target = safe_target_from_normalized(normalized)

    assert target.url == normalized.normalized_url
    assert target.hostname == "xn--e1afmkfd.xn--p1ai"
    assert target.host_header == "xn--e1afmkfd.xn--p1ai:8443"
    assert target.url.endswith("/path?b=2&a=1&a=3")
