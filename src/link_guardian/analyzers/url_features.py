"""Deterministic, offline URL feature extraction."""

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

from link_guardian.config import Settings
from link_guardian.domain.models import Finding, FindingSeverity, Reason
from link_guardian.url_normalization import NormalizedUrl

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_SUSPICIOUS_WORDS = frozenset({"login", "verify", "secure", "account", "update", "wallet"})
_PUNYCODE_PREFIX = "xn--"
_LEGACY_WEIGHT_KEYS = {
    "PUNYCODE_HOST": "punycode",
    "SUSPICIOUS_KEYWORDS": "suspicious_terms",
}


def _decode_idna_hostname(hostname: str) -> str:
    labels: list[str] = []
    for label in hostname.split("."):
        try:
            labels.append(label.encode("ascii").decode("idna"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


def _uses_mixed_latin_and_cyrillic(value: str) -> bool:
    scripts: set[str] = set()
    for character in value:
        name = unicodedata.name(character, "")
        if "LATIN" in name:
            scripts.add("Latin")
        elif "CYRILLIC" in name:
            scripts.add("Cyrillic")
    return scripts == {"Cyrillic", "Latin"}


def _edit_distance(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for left_index, left_character in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_character in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[right_index] + 1,
                    previous[right_index - 1] + (left_character != right_character),
                )
            )
        previous = current
    return previous[-1]


def _lookalike_skeleton(value: str) -> str:
    substitutions = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"})
    return value.lower().translate(substitutions).replace("-", "")


class LexicalURLAnalyzer:
    """Emit deterministic Findings without networking, scoring, or verdicts."""

    def __init__(
        self,
        *,
        shorteners: tuple[str, ...],
        keywords: tuple[str, ...],
        brands: tuple[str, ...],
        long_url_threshold: int,
        many_subdomains_threshold: int,
        many_query_params_threshold: int,
    ) -> None:
        self._shorteners = frozenset(value.lower() for value in shorteners)
        self._keywords = tuple(sorted({value.lower() for value in keywords}))
        self._brands = tuple(sorted({value.lower() for value in brands}))
        self._long_url_threshold = long_url_threshold
        self._many_subdomains_threshold = many_subdomains_threshold
        self._many_query_params_threshold = many_query_params_threshold

    @classmethod
    def from_settings(cls, settings: Settings) -> "LexicalURLAnalyzer":
        """Build an analyzer from validated application configuration."""

        return cls(
            shorteners=settings.lexical_shorteners,
            keywords=settings.lexical_keywords,
            brands=settings.lexical_brands,
            long_url_threshold=settings.lexical_long_url_threshold,
            many_subdomains_threshold=settings.lexical_many_subdomains_threshold,
            many_query_params_threshold=settings.lexical_many_query_params_threshold,
        )

    def analyze(self, url: NormalizedUrl) -> list[Finding]:
        """Return explainable lexical signals in a stable rule order."""

        findings: list[Finding] = []
        parsed = urlsplit(url.normalized_url)
        unicode_hostname = _decode_idna_hostname(url.hostname)

        if url.scheme == "http":
            findings.append(
                self._finding(
                    "PLAIN_HTTP",
                    FindingSeverity.LOW,
                    "The URL uses unencrypted HTTP.",
                    {"scheme": url.scheme},
                )
            )
        else:
            findings.append(
                self._finding(
                    "HTTPS",
                    FindingSeverity.INFO,
                    "The URL uses HTTPS.",
                    {"scheme": url.scheme},
                )
            )

        if url.is_ip_literal:
            findings.append(
                self._finding(
                    "IP_LITERAL",
                    FindingSeverity.MEDIUM,
                    "The URL uses an IP address instead of a domain name.",
                    {"hostname": url.hostname},
                )
            )

        punycode_labels = [
            label for label in url.hostname.split(".") if label.startswith(_PUNYCODE_PREFIX)
        ]
        if punycode_labels:
            findings.append(
                self._finding(
                    "PUNYCODE_HOST",
                    FindingSeverity.LOW,
                    "The hostname contains an internationalized Punycode label.",
                    {"labels": punycode_labels},
                )
            )

        if _uses_mixed_latin_and_cyrillic(unicode_hostname):
            findings.append(
                self._finding(
                    "MIXED_SCRIPTS",
                    FindingSeverity.MEDIUM,
                    "The hostname mixes Latin and Cyrillic characters.",
                    {"unicode_hostname": unicode_hostname, "scripts": ["Cyrillic", "Latin"]},
                )
            )

        if len(url.normalized_url) > self._long_url_threshold:
            findings.append(
                self._finding(
                    "LONG_URL",
                    FindingSeverity.LOW,
                    "The normalized URL is longer than the configured lexical threshold.",
                    {
                        "length": len(url.normalized_url),
                        "threshold": self._long_url_threshold,
                    },
                )
            )

        subdomain_depth = len([label for label in url.subdomain.split(".") if label])
        if subdomain_depth >= self._many_subdomains_threshold:
            findings.append(
                self._finding(
                    "MANY_SUBDOMAINS",
                    FindingSeverity.LOW,
                    "The hostname has many subdomain levels.",
                    {
                        "depth": subdomain_depth,
                        "threshold": self._many_subdomains_threshold,
                    },
                )
            )

        query_items = parse_qsl(parsed.query, keep_blank_values=True)
        if len(query_items) >= self._many_query_params_threshold:
            findings.append(
                self._finding(
                    "MANY_QUERY_PARAMS",
                    FindingSeverity.LOW,
                    "The URL contains many query parameters.",
                    {
                        "count": len(query_items),
                        "threshold": self._many_query_params_threshold,
                    },
                )
            )

        nested_parameters = sorted(
            {
                name
                for name, value in query_items
                if urlsplit(unquote(value).strip()).scheme.lower() in {"http", "https"}
            }
        )
        if nested_parameters:
            findings.append(
                self._finding(
                    "NESTED_URL_PARAMETER",
                    FindingSeverity.MEDIUM,
                    "A query parameter contains another HTTP(S) URL.",
                    {"parameters": nested_parameters},
                )
            )

        default_port = 443 if url.scheme == "https" else 80
        if url.port != default_port:
            findings.append(
                self._finding(
                    "NON_STANDARD_PORT",
                    FindingSeverity.LOW,
                    "The URL uses a non-standard port for its scheme.",
                    {"port": url.port, "scheme": url.scheme},
                )
            )

        if "@" in parsed.path or "@" in parsed.query:
            findings.append(
                self._finding(
                    "AT_SIGN_PRESENT",
                    FindingSeverity.LOW,
                    "The URL path or query contains an @ sign.",
                    {"location": "path_or_query"},
                )
            )

        if url.registrable_domain in self._shorteners:
            findings.append(
                self._finding(
                    "KNOWN_URL_SHORTENER",
                    FindingSeverity.INFO,
                    "The hostname belongs to a configured URL shortening service.",
                    {"domain": url.registrable_domain},
                )
            )

        searchable = unquote(f"{parsed.path}?{parsed.query}").lower()
        matched_keywords = [
            keyword
            for keyword in self._keywords
            if re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", searchable)
        ]
        if matched_keywords:
            findings.append(
                self._finding(
                    "SUSPICIOUS_KEYWORDS",
                    FindingSeverity.LOW,
                    "The path or query contains configured sensitive terms.",
                    {"keywords": matched_keywords},
                )
            )

        encoded_delimiters = sorted(
            {
                match.group(0).lower()
                for match in re.finditer(r"%(?:2f|5c|00)", url.normalized_url, re.I)
            }
        )
        if encoded_delimiters:
            findings.append(
                self._finding(
                    "ENCODED_DELIMITERS",
                    FindingSeverity.LOW,
                    "The URL contains encoded delimiter characters.",
                    {"sequences": encoded_delimiters},
                )
            )

        lookalike = self._brand_lookalike(url)
        if lookalike is not None:
            brand, observed = lookalike
            findings.append(
                self._finding(
                    "BRAND_LOOKALIKE",
                    FindingSeverity.LOW,
                    "The registrable label is visually similar to a configured brand.",
                    {"brand": brand, "observed_label": observed},
                )
            )

        return findings

    @staticmethod
    def _finding(
        code: str,
        severity: FindingSeverity,
        message: str,
        evidence: dict[str, str | int | bool | list[str]],
    ) -> Finding:
        return Finding(
            code=code,
            severity=severity,
            message=message,
            weight_key=_LEGACY_WEIGHT_KEYS.get(code, code.lower()),
            evidence=evidence,
        )

    def _brand_lookalike(self, url: NormalizedUrl) -> tuple[str, str] | None:
        if url.is_ip_literal or not url.registrable_domain:
            return None
        observed = url.registrable_domain.split(".", maxsplit=1)[0].lower()
        observed_skeleton = _lookalike_skeleton(observed)
        for brand in self._brands:
            if observed == brand:
                continue
            if observed_skeleton == brand or _edit_distance(observed_skeleton, brand) == 1:
                return brand, observed
        return None


class URLFeatureAnalyzer:
    """Legacy Reason adapter retained until the dedicated scoring migration."""

    def analyze(self, url: str) -> list[Reason]:
        """Return bounded score contributions for a normalized HTTP(S) URL."""

        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        reasons: list[Reason] = []

        if parsed.scheme.lower() == "http":
            reasons.append(
                Reason(code="plain_http", message="Ссылка использует HTTP.", score_delta=15)
            )
        else:
            reasons.append(Reason(code="https", message="Ссылка использует HTTPS.", score_delta=-5))

        if parsed.username or parsed.password:
            reasons.append(
                Reason(
                    code="embedded_credentials",
                    message="В URL встроены учётные данные или маскирующий символ @.",
                    score_delta=30,
                )
            )

        if self._is_ip_literal(hostname):
            reasons.append(
                Reason(code="ip_literal", message="Вместо домена указан IP-адрес.", score_delta=25)
            )

        extracted = _EXTRACT(hostname)
        labels = hostname.lower().split(".")
        if any(label.startswith(_PUNYCODE_PREFIX) for label in labels):
            reasons.append(
                Reason(
                    code="punycode",
                    message="Домен содержит Punycode; проверьте возможную имитацию имени.",
                    score_delta=20,
                )
            )

        if extracted.subdomain.count(".") >= 2:
            reasons.append(
                Reason(
                    code="many_subdomains",
                    message="У домена необычно много уровней поддоменов.",
                    score_delta=10,
                )
            )

        decoded = unquote(parsed.path + "?" + (parsed.query or "")).lower()
        matched_words = sorted(word for word in _SUSPICIOUS_WORDS if word in decoded)
        if matched_words:
            reasons.append(
                Reason(
                    code="suspicious_terms",
                    message=f"В пути встречаются чувствительные слова: {', '.join(matched_words)}.",
                    score_delta=min(20, len(matched_words) * 5),
                )
            )

        if len(url) > 150:
            reasons.append(Reason(code="long_url", message="URL необычно длинный.", score_delta=10))

        if re.search(r"%(?:2f|5c|00)", url, flags=re.IGNORECASE):
            reasons.append(
                Reason(
                    code="encoded_delimiters",
                    message="URL содержит закодированные разделители.",
                    score_delta=10,
                )
            )

        return reasons

    @staticmethod
    def _is_ip_literal(hostname: str) -> bool:
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return False
        return True
