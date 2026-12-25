"""API scanner for vulnerability assessment."""
from __future__ import annotations

import re
from typing import Any

from src.exceptions import ScanError
from src.utils.logger import setup_logger
from src.utils.findings import finalize_findings

logger = setup_logger("vapt.api")

# API vulnerability patterns
JSON_INJECTION_PATTERNS = [
    r"(?i)(['\"]?\$?\{.*\})",
    r"(?i)(['\"]\s*\|\s*\$\{)",
]

INSECURE_DESERIAL_PATTERNS = [
    r"(?i)(java\.serialize)",
    r"(?i)(pickle\.loads?)",
    r"(?i)(yaml\.load\()",
]


class APIScanner:
    def run(self, target: str) -> dict[str, Any]:
        logger.info("Running API scan on %s", target)
        vulnerabilities = []
        endpoints_tested = 0
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        scan_status = "completed"

        try:
            import requests  # type: ignore
            from requests.exceptions import RequestException

            paths = ["", "/api", "/v1", "/v2", "/graphql", "/swagger.json", "/openapi.json"]
            for path in paths:
                url = target.rstrip("/") + path
                try:
                    resp = requests.get(url, timeout=5, verify=True, allow_redirects=False)
                    endpoints_tested += 1

                    csp = resp.headers.get("content-security-policy")
                    if not csp:
                        vulnerabilities.append({
                            "type": "missing-csp",
                            "severity": "high",
                            "finding": "API endpoint lacks CSP header",
                            "cve": None,
                            "reference_note": "Missing CSP is a configuration finding, not a CVE attribution.",
                            "location": url,
                        })
                        summary["high"] += 1

                    body = resp.text
                    if re.search(r"api[_-]?key\s*[:=]\s*['\"]?[a-z0-9]{20,}", body, re.I):
                        vulnerabilities.append({
                            "type": "credential-exposure",
                            "severity": "critical",
                            "finding": "API key exposed in response",
                            "cve": None,
                            "reference_note": "Potential credential exposure; validate the value and its ownership.",
                            "location": url,
                        })
                        summary["critical"] += 1

                except RequestException as exc:
                    scan_status = "partial"
                    logger.warning("API endpoint request failed for %s: %s", url, exc)

        except ImportError:
            scan_status = "partial"
            logger.warning("requests not installed - skipping API checks")
        except Exception:
            scan_status = "partial"
            logger.exception("Unexpected scanner failure")

        vulnerabilities, summary = finalize_findings(vulnerabilities)
        return {
            "target": target,
            "type": "api",
            "status": scan_status,
            "endpoints_tested": endpoints_tested,
            "vulnerabilities": vulnerabilities,
            "summary": summary,
        }
