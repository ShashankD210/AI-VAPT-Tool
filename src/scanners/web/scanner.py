"""Web scanner for vulnerability assessment."""
from __future__ import annotations

import re
from typing import Any

from src.exceptions import ScanError
from src.utils.logger import setup_logger
from src.utils.findings import finalize_findings

logger = setup_logger("vapt.web")

# Heuristic patterns that may indicate suspicious input or markup
XSS_PATTERNS = [
    r"<script[^>]*>",
    r"javascript:",
    r"on\w+\s*=",
    r"<img[^>]+onerror",
    r"<svg[^>]+onload",
]

SQLI_PATTERNS = [
    r"(?i)(\bunion\b.*\bselect\b)",
    r"(?i)(\binsert\b.*\binto\b)",
    r"(?i)(\bdelete\b.*\bfrom\b)",
    r"(?i)(\bdrop\b.*\btable\b)",
    r"'(\s*OR\s*'|--\s*$|;\s*--)",
]

HEADERS_SECURITY_CHECKS = {
    "x-frame-options": {"missing": "Clickjacking risk"},
    "x-content-type-options": {"missing": "MIME sniffing risk"},
    "x-xss-protection": {"missing": "XSS filter disabled"},
    "content-security-policy": {"missing": "No CSP header"},
    "strict-transport-security": {"missing": "No HSTS header"},
}


class WebScanner:
    def run(self, target: str) -> dict[str, Any]:
        logger.info("Running web scan on %s", target)
        vulnerabilities = []
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        scan_status = "completed"

        try:
            import requests  # type: ignore
            from requests.exceptions import RequestException

            response = requests.get(target, timeout=10, verify=True, allow_redirects=False)
            headers = response.headers

            for header, issue in HEADERS_SECURITY_CHECKS.items():
                if header not in headers:
                    vulnerabilities.append({
                        "type": "missing-header",
                        "severity": "medium",
                        "finding": f"Missing {header} header",
                        "cve": None,
                        "reference_note": issue["missing"],
                        "location": target,
                    })
                    summary["medium"] += 1

            body = response.text[:50000]
            for pattern in XSS_PATTERNS:
                if re.search(pattern, body, re.IGNORECASE):
                    vulnerabilities.append({
                        "type": "xss",
                        "severity": "high",
                        "finding": "Potential XSS pattern detected",
                        "cve": None,
                        "reference_note": "Heuristic pattern match; manually validate exploitability.",
                        "location": target,
                    })
                    summary["high"] += 1

            for pattern in SQLI_PATTERNS:
                if re.search(pattern, body):
                    vulnerabilities.append({
                        "type": "sqli",
                        "severity": "critical",
                        "finding": "SQL injection indicators found",
                        "cve": None,
                        "reference_note": "Heuristic SQL-pattern match; manually validate exploitability.",
                        "location": target,
                    })
                    summary["critical"] += 1

        except ImportError:
            scan_status = "partial"
            logger.warning("requests not installed - skipping HTTP checks")
        except RequestException as exc:
            scan_status = "partial"
            logger.warning("HTTP request failed during scan: %s", exc)
        except Exception:
            scan_status = "partial"
            logger.exception("Unexpected scanner failure")

        vulnerabilities, summary = finalize_findings(vulnerabilities)
        return {
            "target": target,
            "type": "web",
            "status": scan_status,
            "vulnerabilities": vulnerabilities,
            "summary": summary,
        }
