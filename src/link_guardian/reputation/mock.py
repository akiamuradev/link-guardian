"""Offline provider used when no external API key is available."""

from urllib.parse import urlsplit

from link_guardian.domain.models import ReputationResult


class MockReputationProvider:
    """Deterministic provider that never contacts an external service."""

    async def check(self, url: str) -> ReputationResult:
        """Flag only reserved `.test` fixtures explicitly named `flagged`."""

        hostname = (urlsplit(url).hostname or "").lower()
        flagged = hostname == "flagged.test" or hostname.endswith(".flagged.test")
        return ReputationResult(
            provider="mock",
            flagged=flagged,
            confidence=0.95 if flagged else 0.0,
            details="Тестовый provider: сетевой запрос не выполнялся.",
        )
