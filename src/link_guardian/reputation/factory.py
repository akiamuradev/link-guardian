"""Single composition point for reputation provider modes and HTTP lifecycle."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx

from link_guardian.config import Settings
from link_guardian.reputation.base import ReputationProvider
from link_guardian.reputation.disabled import DisabledReputationProvider
from link_guardian.reputation.mock import MockReputationProvider
from link_guardian.reputation.urlhaus import URLhausReputationProvider


@asynccontextmanager
async def reputation_provider_lifespan(settings: Settings) -> AsyncIterator[ReputationProvider]:
    """Create the configured provider and close any provider-owned HTTP client."""

    if settings.reputation_provider == "mock":
        yield MockReputationProvider()
        return
    if settings.reputation_provider == "disabled":
        yield DisabledReputationProvider()
        return
    if settings.reputation_provider == "urlhaus":
        auth_key = settings.urlhaus_auth_key
        if auth_key is None:  # Defensive check; Settings validation normally catches this.
            raise RuntimeError(
                "URLhaus mode requires LINK_GUARDIAN_URLHAUS_AUTH_KEY; "
                "set it in .env or select mock/disabled mode."
            )
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(settings.urlhaus_timeout_seconds),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            yield URLhausReputationProvider(
                client,
                auth_key=auth_key.get_secret_value(),
                api_url=settings.urlhaus_api_url,
            )
        return
    raise RuntimeError(f"Unsupported reputation provider mode: {settings.reputation_provider!r}.")
