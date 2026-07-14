from typing import Any, cast

import httpx
from pydantic import SecretStr
from pytest import MonkeyPatch

from link_guardian.config import Settings
from link_guardian.domain.models import ReputationStatus
from link_guardian.reputation import factory
from link_guardian.reputation.disabled import DisabledReputationProvider
from link_guardian.reputation.factory import reputation_provider_lifespan
from link_guardian.reputation.mock import MockReputationProvider
from link_guardian.reputation.urlhaus import URLhausReputationProvider


async def test_mock_provider_uses_only_reserved_test_domain() -> None:
    provider = MockReputationProvider()

    flagged = await provider.check("https://flagged.test/example")
    ordinary = await provider.check("https://example.com/")

    assert flagged.flagged
    assert not ordinary.flagged


async def test_disabled_provider_never_performs_http() -> None:
    provider = DisabledReputationProvider()

    result = await provider.check("https://example.test/private?token=sensitive")

    assert result.status is ReputationStatus.DISABLED
    assert not result.flagged
    assert result.confidence == 0


async def test_provider_factory_selects_mock_and_disabled_modes() -> None:
    async with reputation_provider_lifespan(Settings(reputation_provider="mock")) as mock:
        assert isinstance(mock, MockReputationProvider)

    async with reputation_provider_lifespan(Settings(reputation_provider="disabled")) as disabled:
        assert isinstance(disabled, DisabledReputationProvider)


async def test_urlhaus_factory_disables_redirects_and_system_proxy(
    monkeypatch: MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class FakeAsyncClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            captured.update(kwargs)
            self.closed = False

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(
            self,
            exc_type: object,
            exc: object,
            traceback: object,
        ) -> None:
            self.closed = True

    monkeypatch.setattr(factory.httpx, "AsyncClient", FakeAsyncClient)
    settings = Settings(
        reputation_provider="urlhaus",
        urlhaus_auth_key=SecretStr("unit-test-key"),
    )

    async with reputation_provider_lifespan(settings) as provider:
        assert isinstance(provider, URLhausReputationProvider)

    assert captured["follow_redirects"] is False
    assert captured["trust_env"] is False
    assert captured.get("verify", True) is True
    assert isinstance(captured["timeout"], httpx.Timeout)
    assert cast(FakeAsyncClient, provider._client).closed  # noqa: SLF001
