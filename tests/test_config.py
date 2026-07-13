import pytest
from pydantic import ValidationError
from pytest import MonkeyPatch

from link_guardian.config import Settings, get_database_url


def test_settings_reject_unsafe_timeout() -> None:
    with pytest.raises(ValidationError):
        Settings(request_timeout_seconds=30)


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
