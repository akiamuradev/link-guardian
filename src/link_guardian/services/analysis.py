"""URL analysis orchestration without embedded scoring policy."""

import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from time import perf_counter

from link_guardian.analyzers.url_features import LexicalURLAnalyzer
from link_guardian.domain.models import (
    AnalysisResult,
    Finding,
    FindingSeverity,
    RedirectHop,
    ReputationStatus,
)
from link_guardian.network.client import NetworkInspectionError, NetworkInspector
from link_guardian.network.dns_guard import UnsafeTargetError
from link_guardian.observability.metrics import observe_analysis
from link_guardian.repositories.base import AnalysisRepository
from link_guardian.reputation.base import ReputationProvider
from link_guardian.scoring import AnalysisCompleteness, ScoringEngine
from link_guardian.url_normalization import URLNormalizer

_LOGGER = logging.getLogger(__name__)


class AnalysisService:
    """Normalize once, collect evidence, score it, and persist the public result."""

    def __init__(
        self,
        normalizer: URLNormalizer,
        lexical_analyzer: LexicalURLAnalyzer,
        reputation_providers: Sequence[ReputationProvider],
        network_client: NetworkInspector,
        scoring_engine: ScoringEngine,
        repository: AnalysisRepository,
        *,
        reputation_provider: str = "unknown",
    ) -> None:
        self._normalizer = normalizer
        self._lexical = lexical_analyzer
        self._reputation = tuple(reputation_providers)
        self._network = network_client
        self._scoring = scoring_engine
        self._repository = repository
        self._reputation_provider = reputation_provider

    async def analyze(self, url: str) -> AnalysisResult:
        """Run the unified deterministic analysis flow and save its result."""

        started = perf_counter()
        try:
            result = await self._analyze(url)
        except Exception as exc:
            duration = perf_counter() - started
            _LOGGER.error(
                "URL analysis failed.",
                extra={
                    "event": "analysis_failed",
                    "error_type": type(exc).__name__,
                    "duration_ms": round(duration * 1000, 3),
                },
            )
            raise

        duration = perf_counter() - started
        observe_analysis(result.verdict.value, self._reputation_provider, duration)
        _LOGGER.info(
            "URL analysis completed.",
            extra={
                "event": "analysis_completed",
                "analysis_id": result.id,
                "verdict": result.verdict.value,
                "risk_score": result.risk_score,
                "duration_ms": round(duration * 1000, 3),
                "reputation_provider": self._reputation_provider,
            },
        )
        return result

    async def _analyze(self, url: str) -> AnalysisResult:
        """Execute the analysis while the public method owns observability."""

        normalized = self._normalizer.normalize(url)
        findings = self._lexical.analyze(normalized)
        final_url: str | None = None
        redirect_chain: list[RedirectHop] = []
        network_complete = True

        try:
            network = await self._network.inspect(normalized)
        except UnsafeTargetError:
            findings.append(
                self._finding(
                    "SSRF_BLOCKED",
                    FindingSeverity.MEDIUM,
                    "The outbound request was blocked by network safety policy.",
                )
            )
        except NetworkInspectionError:
            network_complete = False
            findings.append(
                self._finding(
                    "NETWORK_UNAVAILABLE",
                    FindingSeverity.INFO,
                    "Network metadata could not be collected.",
                )
            )
        else:
            final_url = network.final_url
            redirect_chain = network.redirect_chain
            for hop_index, _hop in enumerate(redirect_chain, start=1):
                findings.append(
                    self._finding(
                        "REDIRECTS",
                        FindingSeverity.INFO,
                        "The request followed an HTTP redirect.",
                        {"hop": hop_index},
                    )
                )
            if normalized.scheme == "https" and final_url.startswith("http://"):
                findings.append(
                    self._finding(
                        "HTTPS_DOWNGRADE",
                        FindingSeverity.MEDIUM,
                        "The redirect chain downgraded from HTTPS to HTTP.",
                    )
                )

        reputation_results = [
            await provider.check(normalized.normalized_url) for provider in self._reputation
        ]
        reputation_complete = all(
            result.status is not ReputationStatus.UNAVAILABLE for result in reputation_results
        )
        scored = self._scoring.score(
            findings,
            reputation_results,
            AnalysisCompleteness(
                lexical_complete=True,
                network_complete=network_complete,
                reputation_complete=reputation_complete,
            ),
        )
        result = AnalysisResult(
            submitted_url=normalized.normalized_url,
            final_url=final_url,
            risk_score=scored.risk_score,
            verdict=scored.verdict,
            reasons=scored.reasons,
            redirect_chain=redirect_chain,
            checked_at=datetime.now(UTC),
        )
        return await self._repository.save(result)

    @staticmethod
    def _finding(
        code: str,
        severity: FindingSeverity,
        message: str,
        evidence: dict[str, str | int | bool | list[str]] | None = None,
    ) -> Finding:
        return Finding(
            code=code,
            severity=severity,
            message=message,
            weight_key=code.lower(),
            evidence=evidence or {},
        )
