import pytest
from pydantic import SecretStr, ValidationError
from pytest import MonkeyPatch

from link_guardian import __version__
from link_guardian.config import Settings, get_database_url


def test_settings_reject_unsafe_timeout() -> None:
    with pytest.raises(ValidationError):
        Settings(request_timeout_seconds=30)


def test_default_user_agent_uses_package_version() -> None:
    assert Settings(_env_file=None).user_agent == f"link-guardian/{__version__}"


def test_application_and_alembic_use_same_environment_database_url(
    monkeypatch: MonkeyPatch,
) -> None:
    database_url = "sqlite+aiosqlite:///./environment.db"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("LINK_GUARDIAN_DATABASE_URL", "sqlite+aiosqlite:///./legacy.db")

    assert Settings().database_url == database_url
    assert get_database_url() == database_url


def test_lexical_lists_can_be_configured_from_environment(
    monkeypatch: MonkeyPatch,
) -> None:
    monkeypatch.setenv("LINK_GUARDIAN_LEXICAL_SHORTENERS", '["short.test"]')
    monkeypatch.setenv("LINK_GUARDIAN_LEXICAL_KEYWORDS", '["confirm"]')
    monkeypatch.setenv("LINK_GUARDIAN_LEXICAL_BRANDS", '["sample"]')

    settings = Settings()

    assert settings.lexical_shorteners == ("short.test",)
    assert settings.lexical_keywords == ("confirm",)
    assert settings.lexical_brands == ("sample",)


def test_scoring_weights_caps_and_thresholds_are_configurable(
    monkeypatch: MonkeyPatch,
) -> None:
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_WEIGHTS", '{"signal":7}')
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_CAPS", '{"signal":14}')
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_CAUTION_THRESHOLD", "10")
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_SUSPICIOUS_THRESHOLD", "30")
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_HIGH_RISK_THRESHOLD", "60")

    settings = Settings()

    assert settings.scoring_weights == {"signal": 7}
    assert settings.scoring_caps == {"signal": 14}
    assert settings.scoring_caution_threshold == 10
    assert settings.scoring_suspicious_threshold == 30
    assert settings.scoring_high_risk_threshold == 60


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        ("urlhaus,mock", ("urlhaus", "mock")),
        ('["mock"]', ("mock",)),
    ],
)
def test_trusted_reputation_providers_accept_plain_and_json_formats(
    monkeypatch: MonkeyPatch,
    configured: str,
    expected: tuple[str, ...],
) -> None:
    monkeypatch.setenv("LINK_GUARDIAN_SCORING_TRUSTED_REPUTATION_PROVIDERS", configured)

    assert Settings().scoring_trusted_reputation_providers == expected


def test_mock_mode_does_not_require_urlhaus_key() -> None:
    settings = Settings(reputation_provider="mock", urlhaus_auth_key=None)

    assert settings.reputation_provider == "mock"
    assert settings.urlhaus_auth_key is None


def test_urlhaus_mode_requires_non_empty_auth_key() -> None:
    with pytest.raises(ValidationError, match="LINK_GUARDIAN_URLHAUS_AUTH_KEY"):
        Settings(reputation_provider="urlhaus", urlhaus_auth_key=None)


def test_urlhaus_secret_is_redacted_from_settings_repr() -> None:
    secret = "test-secret-value"  # noqa: S105 - synthetic redaction fixture
    settings = Settings(
        reputation_provider="urlhaus",
        urlhaus_auth_key=SecretStr(secret),
    )

    assert secret not in repr(settings)


def test_unknown_reputation_provider_is_rejected() -> None:
    with pytest.raises(ValidationError, match="reputation_provider"):
        Settings(reputation_provider="unknown")  # type: ignore[arg-type]


def test_urlhaus_endpoint_must_remain_official() -> None:
    with pytest.raises(ValidationError, match="official URL lookup endpoint"):
        Settings(urlhaus_api_url="https://example.test/api")


def test_urlhaus_timeout_is_strictly_bounded() -> None:
    with pytest.raises(ValidationError):
        Settings(urlhaus_timeout_seconds=11)
