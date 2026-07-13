from collections.abc import Sequence

import dns.asyncresolver
import dns.exception
import dns.resolver
import pytest

from link_guardian.network.dns_guard import DNSGuard, DNSPythonResolver, UnsafeTargetError
from link_guardian.network.errors import DNSResolutionError, NetworkErrorCode


class StubResolver:
    def __init__(self, addresses: Sequence[str]) -> None:
        self.addresses = addresses

    async def resolve(self, hostname: str) -> Sequence[str]:
        return self.addresses


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "::1",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",  # noqa: S104 - policy fixture, no socket is opened
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ],
)
async def test_rejects_forbidden_address_categories(address: str) -> None:
    guard = DNSGuard(StubResolver([address]))

    with pytest.raises(UnsafeTargetError) as error:
        await guard.validate("example.test")

    assert error.value.code is NetworkErrorCode.UNSAFE_ADDRESS
    assert address not in str(error.value)


async def test_accepts_only_global_resolution() -> None:
    guard = DNSGuard(StubResolver(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]))

    assert len(await guard.validate("example.com")) == 2


async def test_accepts_public_ipv4_mapped_ipv6() -> None:
    guard = DNSGuard(StubResolver(["::ffff:93.184.216.34"]))

    assert await guard.validate("example.com") == ("::ffff:93.184.216.34",)


async def test_rejects_mixed_public_and_private_resolution() -> None:
    guard = DNSGuard(StubResolver(["93.184.216.34", "127.0.0.1"]))

    with pytest.raises(UnsafeTargetError):
        await guard.validate("rebinding.test")


async def test_dns_timeout_has_typed_safe_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def timeout(*args: object, **kwargs: object) -> object:
        raise dns.exception.Timeout

    monkeypatch.setattr(dns.asyncresolver, "resolve", timeout)
    resolver = DNSPythonResolver(lifetime_seconds=0.1)

    with pytest.raises(DNSResolutionError) as error:
        await resolver.resolve("example.test")

    assert error.value.code is NetworkErrorCode.DNS_TIMEOUT
    assert "example.test" not in str(error.value)


async def test_dns_resolution_error_has_typed_safe_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fail(*args: object, **kwargs: object) -> object:
        raise dns.resolver.NoNameservers

    monkeypatch.setattr(dns.asyncresolver, "resolve", fail)
    resolver = DNSPythonResolver(lifetime_seconds=0.1)

    with pytest.raises(DNSResolutionError) as error:
        await resolver.resolve("example.test")

    assert error.value.code is NetworkErrorCode.DNS_FAILURE
    assert "example.test" not in str(error.value)


async def test_empty_dns_answer_has_typed_failure() -> None:
    guard = DNSGuard(StubResolver([]))

    with pytest.raises(DNSResolutionError) as error:
        await guard.validate("example.test")

    assert error.value.code is NetworkErrorCode.DNS_FAILURE


async def test_public_dns_addresses_are_sorted_deterministically() -> None:
    guard = DNSGuard(StubResolver(["2606:4700:4700::1111", "93.184.216.35", "93.184.216.34"]))

    assert await guard.validate("example.test") == (
        "93.184.216.34",
        "93.184.216.35",
        "2606:4700:4700::1111",
    )
