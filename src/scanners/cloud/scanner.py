"""Cloud scanner for misconfiguration detection."""
from __future__ import annotations

from typing import Any

from src.exceptions import ScanError
from src.utils.logger import setup_logger
from src.utils.findings import finalize_findings

logger = setup_logger("vapt.cloud")

# Common cloud service vulnerabilities
CLOUD_VULNERABILITIES = {
    "s3": {"severity": "critical", "cve": None, "finding": "Public S3 bucket"},
    "azure-blob": {"severity": "critical", "cve": None, "finding": "Public blob container"},
    "gcs": {"severity": "critical", "cve": None, "finding": "Public GCS bucket"},
}


class CloudScanner:
    def run(self, target: str) -> dict[str, Any]:
        logger.info("Running cloud scan on %s", target)
        vulnerabilities = []
        services = []
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        scan_status = "completed"

        try:
            import requests  # type: ignore
            from requests.exceptions import RequestException

            if target.startswith(("s3://", "http")):
                url = target if target.startswith("http") else f"https://{target[5:]}"
                try:
                    resp = requests.get(url, timeout=5, verify=True, allow_redirects=False)
                    if resp.status_code == 200:
                        services.append({"name": "s3", "status": "accessible"})
                        vulnerabilities.append({
                            "type": "public-storage",
                            "severity": "critical",
                            "finding": "Publicly accessible cloud storage",
                            "cve": None,
                            "reference_note": "Public accessibility requires authorization and policy validation; no CVE inferred.",
                            "location": url,
                        })
                        summary["critical"] += 1
                except RequestException as exc:
                    scan_status = "partial"
                    logger.warning("Cloud storage request failed: %s", exc)

            if "169.254.169.254" in target or "metadata" in target.lower():
                services.append({"name": "metadata", "status": "endpoint-exposed"})
                vulnerabilities.append({
                    "type": "metadata-exposure",
                    "severity": "critical",
                    "finding": "Cloud metadata endpoint exposed (IMDS)",
                    "cve": None,
                    "reference_note": "Metadata endpoint indicator; exposure is not proven by this string match.",
                    "location": "169.254.169.254",
                })
                summary["critical"] += 1

        except ImportError:
            scan_status = "partial"
            logger.warning("requests not installed - skipping cloud checks")
        except Exception:
            scan_status = "partial"
            logger.exception("Unexpected scanner failure")

        vulnerabilities, summary = finalize_findings(vulnerabilities)
        return {
            "target": target,
            "type": "cloud",
            "status": scan_status,
            "services": services,
            "vulnerabilities": vulnerabilities,
            "summary": summary,
        }
