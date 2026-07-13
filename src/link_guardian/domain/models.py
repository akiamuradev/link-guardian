"""Core domain models shared across application layers."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, WithJsonSchema

RawUrl = Annotated[
    str,
    Field(min_length=1, max_length=8192),
    WithJsonSchema({"type": "string", "format": "uri"}),
]


class Verdict(StrEnum):
    """Human-readable risk bands; never a safety guarantee."""

    LOW_RISK = "low_risk"
    CAUTION = "caution"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    KNOWN_MALICIOUS = "known_malicious"
    INCONCLUSIVE = "inconclusive"


class FindingSeverity(StrEnum):
    """Qualitative importance assigned by a signal, not a final verdict."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"


class Finding(BaseModel):
    """Deterministic, explainable evidence emitted by a feature analyzer."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(min_length=1, max_length=80)
    severity: FindingSeverity
    message: str = Field(min_length=1, max_length=500)
    weight_key: str = Field(min_length=1, max_length=80)
    evidence: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)


class Reason(BaseModel):
    """One explainable contribution to the final score."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=500)
    score_delta: int = Field(ge=-100, le=100)


class RedirectHop(BaseModel):
    """Metadata captured for a redirect without reading its body."""

    model_config = ConfigDict(frozen=True)

    url: HttpUrl
    status_code: int = Field(ge=100, le=599)


class ReputationStatus(StrEnum):
    """Availability state of one reputation provider result."""

    AVAILABLE = "available"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"


class ReputationResult(BaseModel):
    """Normalized response from a reputation provider."""

    model_config = ConfigDict(frozen=True)

    provider: str
    flagged: bool = False
    confidence: float = Field(default=0.0, ge=0, le=1)
    details: str | None = None
    status: ReputationStatus = ReputationStatus.AVAILABLE


class AnalysisResult(BaseModel):
    """Complete explainable URL assessment."""

    model_config = ConfigDict(from_attributes=True)

    id: int | None = None
    submitted_url: HttpUrl
    final_url: HttpUrl | None = None
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    reasons: list[Reason]
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    checked_at: datetime
    disclaimer: str = "Оценка риска не гарантирует безопасность ссылки."


class AnalyzeRequest(BaseModel):
    """Public API request body."""

    url: RawUrl
