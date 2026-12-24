"""Regression tests for HTML report rendering."""
from vapt_tool import generate_env_details_html


def test_html_report_counts_findings_instead_of_trusting_summary():
    report = generate_env_details_html(
        [
            {
                "raw": "",
                "json": {
                    "target": "https://app.example",
                    "summary": {"critical": 99, "high": 99},
                    "vulnerabilities": [
                        {"type": "header", "severity": "medium", "cve": None, "finding": "Missing CSP"},
                        {"type": "xss", "severity": "high", "cve": "CVE-2025-0001", "finding": "Potential XSS"},
                    ],
                },
            },
            {
                "raw": "",
                "json": {
                    "target": "https://api.example",
                    "vulnerabilities": [
                        {"type": "tls", "severity": "critical", "cve": None, "finding": "TLS issue"},
                    ],
                },
            },
        ]
    )

    # The document-level summary aggregates across both report cards.
    assert "Critical: 1" in report
    assert "High: 1" in report
    assert "Medium: 1" in report
    assert "Other: 0" in report
    assert "N/A" in report
    assert "CVE-2025-0001" in report
    assert "Critical: 99" not in report


def test_html_report_escapes_untrusted_severity_and_handles_null_fields():
    report = generate_env_details_html(
        [
            {
                "raw": "",
                "json": {
                    "target": "<script>alert(1)</script>",
                    "vulnerabilities": [
                        {
                            "type": None,
                            "severity": "<script>alert(1)</script>",
                            "cve": None,
                            "finding": None,
                        }
                    ],
                },
            }
        ]
    )

    assert "<script>alert(1)</script>" not in report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert "<td class='sev-'>" in report
    assert "N/A" in report
