"""Explicitly disabled URL reputation mode."""

from link_guardian.domain.models import ReputationResult, ReputationStatus


class DisabledReputationProvider:
    """Return a neutral result without performing network activity."""

    async def check(self, url: str) -> ReputationResult:
        """Report the configured disabled state without inspecting the URL."""

        return ReputationResult(
            provider="disabled",
            flagged=False,
            confidence=0.0,
            details="URL reputation lookup is disabled.",
            status=ReputationStatus.DISABLED,
        )
