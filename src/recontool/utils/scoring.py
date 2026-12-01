"""Risk scoring utilities — Finding dataclass and Severity enum."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    """CVSS-aligned severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 0.0,
}


@dataclass
class Finding:
    """A single security finding produced by any analyzer."""

    finding_type: str
    title: str
    description: str
    severity: Severity
    confidence: float = 1.0
    cve_id: str = ""
    cvss_score: float = 0.0
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def risk_score(self) -> float:
        """Weighted risk score: severity weight x confidence."""
        return SEVERITY_WEIGHT[self.severity] * self.confidence


def compute_overall_risk(findings: list[Finding]) -> dict:
    """Compute an overall risk summary from a list of findings."""
    if not findings:
        return {"score": 0.0, "grade": "A", "summary": "No findings detected."}

    total = sum(f.risk_score for f in findings)
    avg = total / len(findings)

    # Grade based on average risk score
    if avg >= 8.0:
        grade = "F"
    elif avg >= 6.0:
        grade = "D"
    elif avg >= 4.0:
        grade = "C"
    elif avg >= 2.0:
        grade = "B"
    else:
        grade = "A"

    by_severity = {}
    for f in findings:
        key = f.severity.value
        by_severity[key] = by_severity.get(key, 0) + 1

    return {
        "score": round(avg, 2),
        "grade": grade,
        "total_findings": len(findings),
        "by_severity": by_severity,
        "summary": f"Risk grade {grade} — {len(findings)} finding(s), avg score {avg:.1f}/10.",
    }
