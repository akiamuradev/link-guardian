"""DNS resolution and address policy for outbound requests."""

import ipaddress
from collections.abc import Sequence
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from link_guardian.network.errors import (
    DNSResolutionError,
    NetworkErrorCode,
    UnsafeTargetError,
)


class HostResolver(Protocol):
    """Injectable asynchronous DNS resolver contract."""

    async def resolve(self, hostname: str) -> Sequence[str]:
        """Resolve all relevant addresses for a hostname."""


class DNSPythonResolver:
    """Resolve complete A and AAAA results using dnspython."""

    def __init__(self, lifetime_seconds: float) -> None:
        self._lifetime = lifetime_seconds

    async def resolve(self, hostname: str) -> Sequence[str]:
        """Return all addresses or fail closed with a typed DNS error."""

        addresses: set[str] = set()
        for record_type in ("A", "AAAA"):
            try:
                answer = await dns.asyncresolver.resolve(
                    hostname,
                    record_type,
                    lifetime=self._lifetime,
                    search=False,
                )
            except dns.resolver.NoAnswer:
                continue
            except dns.exception.Timeout as exc:
                raise DNSResolutionError(
                    NetworkErrorCode.DNS_TIMEOUT,
                    "DNS-проверка превысила допустимое время.",
                ) from exc
            except (
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.exception.DNSException,
            ) as exc:
                raise DNSResolutionError(
                    NetworkErrorCode.DNS_FAILURE,
                    "DNS-проверка не выполнена.",
                ) from exc
            addresses.update(str(item) for item in answer)

        if not addresses:
            raise DNSResolutionError(
                NetworkErrorCode.DNS_FAILURE,
                "Домен не разрешается в IP-адрес.",
            )
        return sorted(addresses)


def _is_forbidden(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return _is_forbidden(address.ipv4_mapped)
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or not address.is_global
    )


class DNSGuard:
    """Require every resolved address to pass the complete outbound policy."""

    def __init__(self, resolver: HostResolver) -> None:
        self._resolver = resolver

    async def validate(self, hostname: str) -> Sequence[str]:
        """Resolve once, reject any unsafe result, and return immutable pinned candidates."""

        try:
            literal = ipaddress.ip_address(hostname)
        except ValueError:
            addresses = await self._resolver.resolve(hostname)
        else:
            addresses = [str(literal)]

        if not addresses:
            raise DNSResolutionError(
                NetworkErrorCode.DNS_FAILURE,
                "Домен не разрешается в IP-адрес.",
            )

        parsed_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        try:
            for value in addresses:
                address = ipaddress.ip_address(value)
                if _is_forbidden(address):
                    raise UnsafeTargetError(
                        NetworkErrorCode.UNSAFE_ADDRESS,
                        "Адрес назначения запрещён сетевой политикой.",
                    )
                parsed_addresses.append(address)
        except ValueError as exc:
            raise DNSResolutionError(
                NetworkErrorCode.DNS_FAILURE,
                "DNS-проверка вернула некорректный результат.",
            ) from exc

        parsed_addresses.sort(key=lambda address: (address.version, int(address)))
        return tuple(str(address) for address in parsed_addresses)


__all__ = ["DNSGuard", "DNSPythonResolver", "HostResolver", "UnsafeTargetError"]
