"""Tests for the scoring module."""

from recontool.utils.scoring import Finding, Severity, compute_overall_risk


def test_finding_risk_score():
    f = Finding(
        finding_type="cve",
        title="Test CVE",
        description="A test finding",
        severity=Severity.HIGH,
        confidence=0.9,
    )
    assert f.risk_score == 7.5 * 0.9


def test_finding_risk_score_info():
    f = Finding(
        finding_type="test",
        title="Info",
        description="Informational",
        severity=Severity.INFO,
    )
    assert f.risk_score == 0.0


def test_compute_overall_risk_empty():
    result = compute_overall_risk([])
    assert result["grade"] == "A"
    assert result["score"] == 0.0


def test_compute_overall_risk_mixed():
    findings = [
        Finding(finding_type="cve", title="Critical", description="", severity=Severity.CRITICAL, confidence=1.0),
        Finding(finding_type="cve", title="Low", description="", severity=Severity.LOW, confidence=1.0),
    ]
    result = compute_overall_risk(findings)
    assert result["total_findings"] == 2
    assert result["grade"] in ("C", "D")
    assert "critical" in result["by_severity"]
    assert "low" in result["by_severity"]


def test_severity_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"
