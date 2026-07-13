"""Provider abstraction for external URL reputation services."""

from typing import Protocol

from link_guardian.domain.models import ReputationResult


class ReputationProvider(Protocol):
    """Normalized asynchronous reputation provider contract."""

    async def check(self, url: str) -> ReputationResult:
        """Return provider-specific reputation evidence for a URL."""
