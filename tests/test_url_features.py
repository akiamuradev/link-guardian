from link_guardian.analyzers.url_features import LexicalURLAnalyzer, URLFeatureAnalyzer
from link_guardian.config import Settings
from link_guardian.domain.models import Finding
from link_guardian.scoring import AnalysisCompleteness, ScoringEngine, ScoringPolicy
from link_guardian.url_normalization import normalize_url


def _lexical_analyzer() -> LexicalURLAnalyzer:
    return LexicalURLAnalyzer.from_settings(Settings())


def _codes(value: str) -> set[str]:
    return {finding.code for finding in _lexical_analyzer().analyze(normalize_url(value))}


def test_flags_ip_http_and_sensitive_terms() -> None:
    reasons = URLFeatureAnalyzer().analyze("http://93.184.216.34/verify/login")
    codes = {reason.code for reason in reasons}

    assert {"plain_http", "ip_literal", "suspicious_terms"} <= codes


def test_https_has_small_negative_signal() -> None:
    reasons = URLFeatureAnalyzer().analyze("https://example.com/")

    assert reasons == [reasons[0].model_copy(update={"code": "https", "score_delta": -5})]


def test_ip_literal_finding() -> None:
    assert "IP_LITERAL" in _codes("https://93.184.216.34/path")


def test_punycode_finding() -> None:
    assert "PUNYCODE_HOST" in _codes("https://xn--e1afmkfd.xn--p1ai/")


def test_mixed_cyrillic_and_latin_finding() -> None:
    assert "MIXED_SCRIPTS" in _codes("https://раypal.com/")


def test_long_url_finding() -> None:
    assert "LONG_URL" in _codes("https://example.com/" + "a" * 150)


def test_many_subdomains_finding() -> None:
    assert "MANY_SUBDOMAINS" in _codes("https://a.b.c.example.com/")


def test_many_query_parameters_finding() -> None:
    assert "MANY_QUERY_PARAMS" in _codes("https://example.com/?a=1&b=2&c=3&d=4&e=5&f=6")


def test_nested_url_parameter_finding() -> None:
    findings = _lexical_analyzer().analyze(
        normalize_url("https://example.com/?next=https%3A%2F%2Ftarget.example%2Flogin")
    )

    nested = next(finding for finding in findings if finding.code == "NESTED_URL_PARAMETER")
    assert nested.evidence == {"parameters": ["next"]}


def test_nonstandard_port_finding() -> None:
    assert "NON_STANDARD_PORT" in _codes("https://example.com:8443/")


def test_at_sign_finding_outside_authority() -> None:
    assert "AT_SIGN_PRESENT" in _codes("https://example.com/path@name")


def test_known_shortener_finding() -> None:
    assert "KNOWN_URL_SHORTENER" in _codes("https://bit.ly/abc")


def test_suspicious_keyword_finding_is_explainable() -> None:
    findings = _lexical_analyzer().analyze(normalize_url("https://example.com/account/verify"))

    finding = next(item for item in findings if item.code == "SUSPICIOUS_KEYWORDS")
    assert finding.evidence == {"keywords": ["account", "verify"]}
    assert "malicious" not in finding.message.lower()


def test_cautious_brand_lookalike_finding() -> None:
    findings = _lexical_analyzer().analyze(normalize_url("https://paypa1.com/"))

    finding = next(item for item in findings if item.code == "BRAND_LOOKALIKE")
    assert finding.evidence == {"brand": "paypal", "observed_label": "paypa1"}


def test_ordinary_url_has_only_explanatory_https_finding() -> None:
    findings = _lexical_analyzer().analyze(normalize_url("https://example.com/docs?id=1"))

    assert [finding.code for finding in findings] == ["HTTPS"]


def test_findings_are_deterministic_and_use_finding_contract() -> None:
    analyzer = _lexical_analyzer()
    normalized = normalize_url("https://bit.ly/account?next=https%3A%2F%2Fexample.com")

    first = analyzer.analyze(normalized)
    second = analyzer.analyze(normalized)

    assert first == second
    assert all(isinstance(item, Finding) for item in first)
    assert {item.code: item.weight_key for item in first} == {
        "ENCODED_DELIMITERS": "encoded_delimiters",
        "HTTPS": "https",
        "KNOWN_URL_SHORTENER": "known_url_shortener",
        "NESTED_URL_PARAMETER": "nested_url_parameter",
        "SUSPICIOUS_KEYWORDS": "suspicious_terms",
    }


def test_legacy_reason_adapter_and_new_flow_have_equivalent_score_for_existing_rules() -> None:
    value = "http://93.184.216.34/verify/login"
    legacy_reasons = URLFeatureAnalyzer().analyze(value)
    settings = Settings()
    findings = LexicalURLAnalyzer.from_settings(settings).analyze(normalize_url(value))

    scored = ScoringEngine(ScoringPolicy.from_settings(settings)).score(
        findings,
        [],
        AnalysisCompleteness(True, True, True),
    )

    legacy_contributions = {reason.code: reason.score_delta for reason in legacy_reasons}
    new_contributions = {reason.code: reason.score_delta for reason in scored.reasons}

    assert new_contributions == legacy_contributions
