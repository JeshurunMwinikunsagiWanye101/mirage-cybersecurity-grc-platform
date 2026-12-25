"""Pure GRC domain logic: risk scoring, residual risk, treatment validation,
ISO/IEC 27001:2022 Annex A control catalogue subset, compliance maths.

Standards context is recorded with dates in docs; this software does not
certify any organisation or guarantee regulatory compliance.
"""

from __future__ import annotations

import re
from datetime import date

# ISO/IEC 27001:2022 Annex A — representative subset (of 93 controls) with
# accurate control names, used for mapping demonstrations. Full catalogue:
# ISO/IEC 27001:2022 Annex A.
ISO27001_ANNEX_A_SUBSET: dict[str, str] = {
    "A.5.1": "Policies for information security",
    "A.5.15": "Access control",
    "A.5.19": "Information security in supplier relationships",
    "A.5.31": "Legal, statutory, regulatory and contractual requirements",
    "A.5.34": "Privacy and protection of personal information",
    "A.5.35": "Independent review of information security",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.13": "Backup",
    "A.8.15": "Logging",
    "A.8.24": "Use of cryptography",
}

CONTROL_STATUSES = {"NOT_IMPLEMENTED", "PARTIAL", "IMPLEMENTED", "NOT_APPLICABLE"}
TREATMENTS = {"mitigate", "transfer", "accept", "avoid"}
RISK_STATUSES = {"OPEN", "MITIGATING", "ACCEPTED", "CLOSED"}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class DomainError(ValueError):
    pass


def _score(value: int, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 5:
        raise DomainError(f"{field} must be an integer in 1..5")
    return value


def risk_band(score: int) -> str:
    if score >= 20:
        return "CRITICAL"
    if score >= 12:
        return "HIGH"
    if score >= 6:
        return "MEDIUM"
    return "LOW"


def inherent_risk(likelihood: int, impact: int) -> int:
    return _score(likelihood, "likelihood") * _score(impact, "impact")


def residual_risk(likelihood: int, impact: int, control_effectiveness_pct: int) -> int:
    """Residual = inherent reduced by demonstrable control effectiveness (0..90%)."""
    inherent = inherent_risk(likelihood, impact)
    pct = control_effectiveness_pct
    if not isinstance(pct, int) or isinstance(pct, bool) or not 0 <= pct <= 90:
        raise DomainError("control_effectiveness must be an integer in 0..90")
    return max(1, round(inherent * (1 - pct / 100)))


def validate_treatment(treatment: str, *, residual_score: int,
                       acceptance_expiry: str | None, today: date | None = None) -> None:
    if treatment not in TREATMENTS:
        raise DomainError(f"treatment must be one of {sorted(TREATMENTS)}")
    if treatment == "accept":
        if residual_score >= 12:
            raise DomainError("HIGH/CRITICAL residual risk cannot be accepted without mitigation plan review")
        if not acceptance_expiry or not _DATE_RE.match(acceptance_expiry):
            raise DomainError("Risk acceptance requires an acceptance_expiry date (YYYY-MM-DD)")
        try:
            expiry = date.fromisoformat(acceptance_expiry)
        except ValueError as exc:
            raise DomainError(f"Invalid acceptance_expiry date: {acceptance_expiry}") from exc
        if today is not None and expiry <= today:
            raise DomainError("acceptance_expiry must be in the future")


def validate_control_status(status: str) -> str:
    cleaned = (status or "").strip().upper()
    if cleaned not in CONTROL_STATUSES:
        raise DomainError(f"status must be one of {sorted(CONTROL_STATUSES)}")
    return cleaned


def validate_iso_id(iso_id: str) -> str:
    cleaned = (iso_id or "").strip().upper()
    if cleaned not in ISO27001_ANNEX_A_SUBSET:
        raise DomainError(f"Unknown ISO 27001 Annex A control in bundled subset: {iso_id!r}")
    return cleaned


def compliance_percentage(statuses: list[str]) -> float:
    """IMPLEMENTED=100%, PARTIAL=50%, NOT_IMPLEMENTED=0%; N/A excluded."""
    applicable = [s for s in statuses if s != "NOT_APPLICABLE"]
    if not applicable:
        return 100.0
    points = sum(1.0 if s == "IMPLEMENTED" else 0.5 if s == "PARTIAL" else 0.0 for s in applicable)
    return round(points / len(applicable) * 100, 1)


def risk_appetite_decision(residual_score: int, appetite_max: int = 11) -> str:
    return "WITHIN_APPETITE" if residual_score <= appetite_max else "EXCEEDS_APPETITE"
