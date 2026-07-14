import pytest

from link_guardian.domain.models import (
    Finding,
    FindingSeverity,
    ReputationResult,
    ReputationStatus,
    Verdict,
)
from link_guardian.scoring import AnalysisCompleteness, ScoringEngine, ScoringPolicy

_COMPLETE = AnalysisCompleteness(True, True, True)


def _policy(
    *,
    weight: int = 1,
    cap: int = 100,
    trusted: frozenset[str] = frozenset({"trusted"}),
) -> ScoringPolicy:
    return ScoringPolicy(
        weights={"signal": weight, "network_unavailable": 0, "reputation_flagged": 60},
        caps={"signal": cap},
        default_finding_cap=100,
        caution_threshold=15,
        suspicious_threshold=35,
        high_risk_threshold=70,
        confirmed_malicious_score=100,
        trusted_reputation_providers=trusted,
    )


def _finding(weight_key: str = "signal", index: int = 0) -> Finding:
    return Finding(
        code=weight_key.upper(),
        severity=FindingSeverity.LOW,
        message=f"Signal {index}",
        weight_key=weight_key,
        evidence={"index": index},
    )


@pytest.mark.parametrize(
    ("count", "verdict"),
    [
        (0, Verdict.LOW_RISK),
        (14, Verdict.LOW_RISK),
        (15, Verdict.CAUTION),
        (34, Verdict.CAUTION),
        (35, Verdict.SUSPICIOUS),
        (69, Verdict.SUSPICIOUS),
        (70, Verdict.HIGH_RISK),
    ],
)
def test_verdict_boundaries(count: int, verdict: Verdict) -> None:
    result = ScoringEngine(_policy()).score(
        [_finding(index=index) for index in range(count)], [], _COMPLETE
    )

    assert result.risk_score == count
    assert result.verdict is verdict


@pytest.mark.parametrize(("weight", "expected"), [(-20, 0), (150, 100)])
def test_score_is_always_bounded(weight: int, expected: int) -> None:
    result = ScoringEngine(_policy(weight=weight, cap=200)).score([_finding()], [], _COMPLETE)

    assert result.risk_score == expected


def test_multiple_weak_findings_accumulate() -> None:
    result = ScoringEngine(_policy(weight=5)).score(
        [_finding(index=index) for index in range(4)], [], _COMPLETE
    )

    assert result.risk_score == 20
    assert result.verdict is Verdict.CAUTION


def test_one_strong_finding_can_produce_high_risk() -> None:
    result = ScoringEngine(_policy(weight=80)).score([_finding()], [], _COMPLETE)

    assert result.risk_score == 80
    assert result.verdict is Verdict.HIGH_RISK


def test_repeated_finding_contribution_is_capped() -> None:
    result = ScoringEngine(_policy(weight=10, cap=25)).score(
        [_finding(index=index) for index in range(5)], [], _COMPLETE
    )

    assert result.risk_score == 25
    assert result.reasons[0].score_delta == 25


def test_trusted_confirmed_reputation_has_priority() -> None:
    reputation = ReputationResult(provider="trusted", flagged=True, confidence=1)

    result = ScoringEngine(_policy()).score([], [reputation], _COMPLETE)

    assert result.risk_score == 100
    assert result.verdict is Verdict.KNOWN_MALICIOUS


def test_disabled_provider_adds_no_malicious_score() -> None:
    reputation = ReputationResult(
        provider="trusted",
        flagged=False,
        status=ReputationStatus.DISABLED,
    )

    result = ScoringEngine(_policy()).score([], [reputation], _COMPLETE)

    assert result.risk_score == 0
    assert result.verdict is Verdict.LOW_RISK
    assert result.reasons[0].code == "reputation_disabled"


def test_unavailable_provider_adds_no_score_and_incomplete_is_inconclusive() -> None:
    reputation = ReputationResult(
        provider="trusted",
        flagged=False,
        status=ReputationStatus.UNAVAILABLE,
    )
    incomplete = AnalysisCompleteness(True, True, False)

    result = ScoringEngine(_policy()).score([], [reputation], incomplete)

    assert result.risk_score == 0
    assert result.verdict is Verdict.INCONCLUSIVE


def test_conflicting_providers_are_explicit_but_confirmed_threat_wins() -> None:
    results = [
        ReputationResult(provider="trusted", flagged=True, confidence=1),
        ReputationResult(provider="other", flagged=False),
    ]

    result = ScoringEngine(_policy()).score([], results, _COMPLETE)

    assert result.verdict is Verdict.KNOWN_MALICIOUS
    assert any(reason.code == "reputation_conflict" for reason in result.reasons)


def test_network_timeout_alone_is_not_malicious_and_is_inconclusive() -> None:
    incomplete = AnalysisCompleteness(True, False, True)

    result = ScoringEngine(_policy()).score([_finding("network_unavailable")], [], incomplete)

    assert result.risk_score == 0
    assert result.verdict is Verdict.INCONCLUSIVE


def test_identical_inputs_produce_identical_output_and_sorted_reasons() -> None:
    engine = ScoringEngine(_policy(weight=20))
    findings = [_finding(index=2), _finding("network_unavailable", index=1)]

    first = engine.score(findings, [], _COMPLETE)
    second = engine.score(findings, [], _COMPLETE)

    assert first == second
    assert [reason.score_delta for reason in first.reasons] == [20, 0]


def test_urlhaus_flag_is_not_confirmed_when_provider_is_untrusted() -> None:
    reputation = ReputationResult(provider="urlhaus", flagged=True, confidence=0.9)

    result = ScoringEngine(_policy(trusted=frozenset({"mock"}))).score([], [reputation], _COMPLETE)

    assert result.risk_score == 60
    assert result.verdict is Verdict.SUSPICIOUS


def test_urlhaus_flag_is_confirmed_only_when_explicitly_trusted() -> None:
    reputation = ReputationResult(provider="urlhaus", flagged=True, confidence=0.9)

    result = ScoringEngine(_policy(trusted=frozenset({"urlhaus"}))).score(
        [], [reputation], _COMPLETE
    )

    assert result.risk_score == 100
    assert result.verdict is Verdict.KNOWN_MALICIOUS


def test_no_results_does_not_reduce_existing_score() -> None:
    reputation = ReputationResult(provider="urlhaus", flagged=False, confidence=0)

    result = ScoringEngine(_policy(weight=20)).score([_finding()], [reputation], _COMPLETE)

    assert result.risk_score == 20
    clear_reason = next(reason for reason in result.reasons if reason.code == "reputation_clear")
    assert clear_reason.score_delta == 0
