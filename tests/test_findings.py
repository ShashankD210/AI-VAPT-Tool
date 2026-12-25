"""Tests for normalized scanner finding output."""
from src.utils.findings import finalize_findings


def test_findings_are_deduplicated_scored_and_resummarized():
    findings = [
        {"type": "header", "finding": "Missing CSP", "location": "https://example.test", "severity": "HIGH"},
        {"type": "header", "finding": "Missing CSP", "location": "https://example.test", "severity": "high"},
        {"type": "port", "finding": "Open SSH", "location": "192.0.2.2:22", "severity": "medium"},
        {"type": "note", "finding": "Informational note", "location": "x", "severity": "unknown"},
    ]
    unique, summary = finalize_findings(findings)
    assert len(unique) == 3
    assert summary == {"critical": 0, "high": 1, "medium": 1, "low": 0}
    assert unique[0]["severity_score"] == 8
    assert unique[2]["severity"] == "info"
    assert unique[2]["severity_score"] == 0
