from datetime import UTC, datetime

from link_guardian.domain.models import AnalysisResult, Reason, Verdict


def test_analysis_result_contains_explanation_and_disclaimer() -> None:
    result = AnalysisResult(
        submitted_url="https://example.com",
        risk_score=10,
        verdict=Verdict.LOW_RISK,
        reasons=[Reason(code="https", message="HTTPS используется", score_delta=-5)],
        checked_at=datetime.now(UTC),
    )

    assert result.reasons
    assert "не гарантирует" in result.disclaimer


def test_public_analysis_result_schema_is_unchanged_by_provider_integrations() -> None:
    properties = set(AnalysisResult.model_json_schema()["properties"])

    assert properties == {
        "id",
        "submitted_url",
        "final_url",
        "risk_score",
        "verdict",
        "reasons",
        "redirect_chain",
        "checked_at",
        "disclaimer",
    }
