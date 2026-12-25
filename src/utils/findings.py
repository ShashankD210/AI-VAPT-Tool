"""Normalize, score, and deduplicate scanner findings."""
from __future__ import annotations

from typing import Any

SEVERITY_SCORES = {
    "critical": 10,
    "high": 8,
    "medium": 5,
    "low": 2,
    "info": 0,
    "informational": 0,
}


def finalize_findings(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Deduplicate stable finding identities and recompute severity counts."""
    unique: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        severity = str(finding.get("severity", "info")).strip().lower()
        if severity not in SEVERITY_SCORES:
            severity = "info"
        normalized = dict(finding)
        normalized["severity"] = severity
        normalized["severity_score"] = SEVERITY_SCORES[severity]
        identity = (
            str(normalized.get("type", "")).strip().casefold(),
            str(normalized.get("finding", "")).strip().casefold(),
            str(normalized.get("location", "")).strip().casefold(),
            str(normalized.get("cve") or "").strip().casefold(),
        )
        if identity not in unique:
            unique[identity] = normalized

    result = list(unique.values())
    summary = {level: 0 for level in ("critical", "high", "medium", "low")}
    for finding in result:
        if finding["severity"] in summary:
            summary[finding["severity"]] += 1
    return result, summary
