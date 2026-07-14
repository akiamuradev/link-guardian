from link_guardian.analyzers.url_features import LexicalURLAnalyzer
from link_guardian.config import Settings
from link_guardian.domain.models import (
    AnalysisResult,
    RedirectHop,
    ReputationResult,
    ReputationStatus,
    Verdict,
)
from link_guardian.network.client import NetworkInspection
from link_guardian.network.errors import NetworkErrorCode, NetworkInspectionError
from link_guardian.reputation.base import ReputationProvider
from link_guardian.reputation.mock import MockReputationProvider
from link_guardian.scoring import ScoringEngine, ScoringPolicy
from link_guardian.services.analysis import AnalysisService
from link_guardian.url_normalization import NormalizedUrl, URLNormalizer


class MemoryRepository:
    def __init__(self) -> None:
        self.items: list[AnalysisResult] = []

    async def save(self, result: AnalysisResult) -> AnalysisResult:
        saved = result.model_copy(update={"id": len(self.items) + 1})
        self.items.append(saved)
        return saved

    async def get(self, analysis_id: int) -> AnalysisResult | None:
        return next((item for item in self.items if item.id == analysis_id), None)

    async def list_recent(self, limit: int = 20) -> list[AnalysisResult]:
        return self.items[-limit:]


class CountingNormalizer(URLNormalizer):
    def __init__(self) -> None:
        super().__init__(max_length=2048)
        self.calls: list[str] = []

    def normalize(self, value: str) -> NormalizedUrl:
        self.calls.append(value)
        return super().normalize(value)


class SuccessfulNetworkClient:
    def __init__(self) -> None:
        self.received: list[NormalizedUrl] = []

    async def inspect(self, url: NormalizedUrl) -> NetworkInspection:
        self.received.append(url)
        return NetworkInspection(final_url=url.normalized_url, redirect_chain=[])


class DowngradeNetworkClient:
    async def inspect(self, url: NormalizedUrl) -> NetworkInspection:
        return NetworkInspection(
            final_url="http://example.com/end",
            redirect_chain=[RedirectHop(url=url.normalized_url, status_code=302)],
        )


class FailingNetworkClient:
    async def inspect(self, url: NormalizedUrl) -> NetworkInspection:
        raise NetworkInspectionError(NetworkErrorCode.CONNECT_TIMEOUT, "Timed out.")


class UnavailableProvider:
    async def check(self, url: str) -> ReputationResult:
        return ReputationResult(provider="offline", status=ReputationStatus.UNAVAILABLE)


class FlaggedURLhausProvider:
    async def check(self, url: str) -> ReputationResult:
        return ReputationResult(provider="urlhaus", flagged=True, confidence=0.9)


def _service(
    repository: MemoryRepository,
    network_client: SuccessfulNetworkClient | DowngradeNetworkClient | FailingNetworkClient,
    *,
    normalizer: URLNormalizer | None = None,
    providers: list[ReputationProvider] | None = None,
) -> AnalysisService:
    settings = Settings()
    return AnalysisService(
        normalizer or URLNormalizer(max_length=settings.max_url_length),
        LexicalURLAnalyzer.from_settings(settings),
        providers or [MockReputationProvider()],
        network_client,
        ScoringEngine(ScoringPolicy.from_settings(settings)),
        repository,
    )


async def test_service_normalizes_once_and_passes_same_model_to_network() -> None:
    repository = MemoryRepository()
    normalizer = CountingNormalizer()
    network = SuccessfulNetworkClient()
    service = _service(repository, network, normalizer=normalizer)

    result = await service.analyze(" HTTPS://EXAMPLE.COM:443/path?b=2&a=1 ")

    assert normalizer.calls == [" HTTPS://EXAMPLE.COM:443/path?b=2&a=1 "]
    assert network.received[0].normalized_url == "https://example.com/path?b=2&a=1"
    assert str(result.submitted_url) == "https://example.com/path?b=2&a=1"


async def test_ordinary_url_is_saved_with_public_contract() -> None:
    repository = MemoryRepository()
    service = _service(repository, SuccessfulNetworkClient())

    result = await service.analyze("https://example.com/")

    assert result.id == 1
    assert result.verdict is Verdict.LOW_RISK
    assert result.risk_score == 0
    assert repository.items == [result]


async def test_suspicious_lexical_url_is_scored_by_engine() -> None:
    repository = MemoryRepository()
    service = _service(repository, SuccessfulNetworkClient())

    result = await service.analyze("http://93.184.216.34/account/verify")

    assert result.verdict is Verdict.SUSPICIOUS
    assert result.risk_score == 50
    assert {reason.code for reason in result.reasons} >= {
        "ip_literal",
        "plain_http",
        "suspicious_terms",
    }


async def test_https_downgrade_becomes_scored_finding() -> None:
    repository = MemoryRepository()
    service = _service(repository, DowngradeNetworkClient())

    result = await service.analyze("https://example.com/start")

    assert any(reason.code == "https_downgrade" for reason in result.reasons)
    assert result.risk_score == 18
    assert result.verdict is Verdict.CAUTION


async def test_mock_confirmed_threat_has_known_malicious_verdict() -> None:
    repository = MemoryRepository()
    service = _service(repository, SuccessfulNetworkClient())

    result = await service.analyze("https://flagged.test/path")

    assert result.verdict is Verdict.KNOWN_MALICIOUS
    assert result.risk_score == 100
    assert any(reason.code == "reputation_flagged" for reason in result.reasons)


async def test_network_failure_is_inconclusive_not_malicious() -> None:
    repository = MemoryRepository()
    service = _service(repository, FailingNetworkClient())

    result = await service.analyze("https://example.com/")

    assert result.risk_score == 0
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(reason.code == "network_unavailable" for reason in result.reasons)


async def test_unavailable_reputation_makes_analysis_inconclusive() -> None:
    repository = MemoryRepository()
    service = _service(
        repository,
        SuccessfulNetworkClient(),
        providers=[UnavailableProvider()],
    )

    result = await service.analyze("https://example.com/")

    assert result.risk_score == 0
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(reason.code == "reputation_unavailable" for reason in result.reasons)


async def test_urlhaus_result_flows_through_service_without_becoming_trusted() -> None:
    repository = MemoryRepository()
    service = _service(
        repository,
        SuccessfulNetworkClient(),
        providers=[FlaggedURLhausProvider()],
    )

    result = await service.analyze("https://example.com/")

    assert result.verdict is Verdict.SUSPICIOUS
    assert result.risk_score == 55
    assert any(reason.code == "reputation_flagged" for reason in result.reasons)
