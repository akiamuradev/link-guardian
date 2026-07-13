"""Deterministic, configuration-driven scoring of collected evidence."""

from collections import defaultdict
from dataclasses import dataclass

from link_guardian.config import Settings
from link_guardian.domain.models import (
    Finding,
    Reason,
    ReputationResult,
    ReputationStatus,
    Verdict,
)


def _bounded_reason_contribution(value: int) -> int:
    return min(100, max(-100, value))


@dataclass(frozen=True, slots=True)
class AnalysisCompleteness:
    """Record whether each required analysis component produced a result."""

    lexical_complete: bool
    network_complete: bool
    reputation_complete: bool

    @property
    def is_complete(self) -> bool:
        """Return whether all mandatory components completed."""

        return self.lexical_complete and self.network_complete and self.reputation_complete


@dataclass(frozen=True, slots=True)
class ScoringPolicy:
    """Immutable weights, caps, thresholds, and reputation trust policy."""

    weights: dict[str, int]
    caps: dict[str, int]
    default_finding_cap: int
    caution_threshold: int
    suspicious_threshold: int
    high_risk_threshold: int
    confirmed_malicious_score: int
    trusted_reputation_providers: frozenset[str]

    def __post_init__(self) -> None:
        if not (
            0
            <= self.caution_threshold
            < self.suspicious_threshold
            < self.high_risk_threshold
            <= 100
        ):
            raise ValueError("Scoring thresholds must be strictly increasing within 0..100.")

    @classmethod
    def from_settings(cls, settings: Settings) -> "ScoringPolicy":
        """Create an immutable scoring policy from validated application settings."""

        return cls(
            weights=dict(settings.scoring_weights),
            caps=dict(settings.scoring_caps),
            default_finding_cap=settings.scoring_default_finding_cap,
            caution_threshold=settings.scoring_caution_threshold,
            suspicious_threshold=settings.scoring_suspicious_threshold,
            high_risk_threshold=settings.scoring_high_risk_threshold,
            confirmed_malicious_score=settings.scoring_confirmed_malicious_score,
            trusted_reputation_providers=frozenset(
                provider.lower() for provider in settings.scoring_trusted_reputation_providers
            ),
        )


@dataclass(frozen=True, slots=True)
class ScoringResult:
    """Final bounded score, verdict, and compatibility reasons."""

    risk_score: int
    verdict: Verdict
    reasons: list[Reason]


class ScoringEngine:
    """Combine findings and reputation evidence without analyzer-specific constants."""

    def __init__(self, policy: ScoringPolicy) -> None:
        self._policy = policy

    def score(
        self,
        findings: list[Finding],
        reputation_results: list[ReputationResult],
        completeness: AnalysisCompleteness,
    ) -> ScoringResult:
        """Return a deterministic bounded assessment for collected evidence."""

        reasons = self._finding_reasons(findings)
        reputation_reasons, confirmed_threat = self._reputation_reasons(reputation_results)
        reasons.extend(reputation_reasons)
        raw_score = sum(reason.score_delta for reason in reasons)
        if confirmed_threat:
            raw_score = max(raw_score, self._policy.confirmed_malicious_score)
        risk_score = min(100, max(0, raw_score))
        verdict = self._verdict(risk_score, completeness, confirmed_threat)
        reasons.sort(key=lambda reason: (-reason.score_delta, reason.code, reason.message))
        return ScoringResult(risk_score=risk_score, verdict=verdict, reasons=reasons)

    def _finding_reasons(self, findings: list[Finding]) -> list[Reason]:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for finding in findings:
            grouped[finding.weight_key].append(finding)

        reasons: list[Reason] = []
        for weight_key in sorted(grouped):
            matching = grouped[weight_key]
            weight = self._policy.weights.get(weight_key, 0)
            cap = self._policy.caps.get(weight_key, self._policy.default_finding_cap)
            raw_contribution = weight * len(matching)
            contribution = (
                min(raw_contribution, cap) if weight >= 0 else max(raw_contribution, -cap)
            )
            contribution = _bounded_reason_contribution(contribution)
            message = matching[0].message
            if len(matching) > 1:
                message = f"{message} Signals observed: {len(matching)}."
            reasons.append(Reason(code=weight_key, message=message, score_delta=contribution))
        return reasons

    def _reputation_reasons(
        self,
        results: list[ReputationResult],
    ) -> tuple[list[Reason], bool]:
        reasons: list[Reason] = []
        confirmed_threat = False
        has_flagged = False
        has_clear = False

        for result in sorted(results, key=lambda item: item.provider.lower()):
            provider = result.provider
            if result.status is ReputationStatus.DISABLED:
                reasons.append(
                    Reason(
                        code="reputation_disabled",
                        message=f"Reputation provider {provider} is disabled.",
                        score_delta=0,
                    )
                )
                continue
            if result.status is ReputationStatus.UNAVAILABLE:
                reasons.append(
                    Reason(
                        code="reputation_unavailable",
                        message=f"Reputation provider {provider} is unavailable.",
                        score_delta=0,
                    )
                )
                continue
            if result.flagged:
                has_flagged = True
                trusted = provider.lower() in self._policy.trusted_reputation_providers
                confirmed_threat = confirmed_threat or trusted
                contribution = (
                    self._policy.confirmed_malicious_score
                    if trusted
                    else self._policy.weights.get("reputation_flagged", 0)
                )
                reasons.append(
                    Reason(
                        code="reputation_flagged",
                        message=f"Reputation provider {provider} reported a threat.",
                        score_delta=_bounded_reason_contribution(contribution),
                    )
                )
            else:
                has_clear = True
                reasons.append(
                    Reason(
                        code="reputation_clear",
                        message=f"Reputation provider {provider} reported no threat.",
                        score_delta=0,
                    )
                )

        if has_flagged and has_clear:
            reasons.append(
                Reason(
                    code="reputation_conflict",
                    message="Reputation providers returned conflicting results.",
                    score_delta=0,
                )
            )
        return reasons, confirmed_threat

    def _verdict(
        self,
        score: int,
        completeness: AnalysisCompleteness,
        confirmed_threat: bool,
    ) -> Verdict:
        if confirmed_threat:
            return Verdict.KNOWN_MALICIOUS
        if not completeness.is_complete:
            return Verdict.INCONCLUSIVE
        if score >= self._policy.high_risk_threshold:
            return Verdict.HIGH_RISK
        if score >= self._policy.suspicious_threshold:
            return Verdict.SUSPICIOUS
        if score >= self._policy.caution_threshold:
            return Verdict.CAUTION
        return Verdict.LOW_RISK
