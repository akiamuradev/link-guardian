from link_guardian.reputation.mock import MockReputationProvider


async def test_mock_provider_uses_only_reserved_test_domain() -> None:
    provider = MockReputationProvider()

    flagged = await provider.check("https://flagged.test/example")
    ordinary = await provider.check("https://example.com/")

    assert flagged.flagged
    assert not ordinary.flagged
