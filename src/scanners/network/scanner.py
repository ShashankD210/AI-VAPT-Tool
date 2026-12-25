"""Network scanner for vulnerability assessment."""
from __future__ import annotations

from typing import Any

from src.exceptions import ScanError
from src.utils.logger import setup_logger
from src.utils.findings import finalize_findings

logger = setup_logger("vapt.network")

# Common service ports that warrant manual review
VULNERABLE_SERVICES = {
    21: {"service": "ftp", "severity": "high", "cve": None},
    22: {"service": "ssh", "severity": "medium", "cve": None},
    23: {"service": "telnet", "severity": "critical", "cve": None},
    25: {"service": "smtp", "severity": "medium", "cve": None},
    80: {"service": "http", "severity": "medium", "cve": None},
    443: {"service": "https", "severity": "medium", "cve": None},
    3306: {"service": "mysql", "severity": "high", "cve": None},
    5432: {"service": "postgresql", "severity": "high", "cve": None},
    6379: {"service": "redis", "severity": "critical", "cve": None},
    27017: {"service": "mongodb", "severity": "high", "cve": None},
}


class NetworkScanner:
    def run(self, target: str) -> dict[str, Any]:
        logger.info("Running network scan on %s", target)
        vulnerabilities = []
        open_ports = []
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        scan_status = "completed"

        try:
            import nmap  # type: ignore

            scanner = nmap.PortScanner()
            scanner.scan(target, arguments="-sT -T4 --top-ports 100")

            for host in scanner.all_hosts():
                for proto in scanner[host].all_protocols():
                    ports = scanner[host][proto].keys()
                    for port in ports:
                        state = scanner[host][proto][port]["state"]
                        if state == "open":
                            open_ports.append(port)
                            svc_info = VULNERABLE_SERVICES.get(port, {})
                            if svc_info:
                                vulnerabilities.append({
                                    "type": "open-port",
                                    "severity": svc_info["severity"],
                                    "finding": f"Open port {port} - {svc_info['service']} service",
                                    "cve": None,
                                    "reference_note": "Open port/service fingerprint alone does not identify a CVE; validate product version and configuration.",
                                    "location": f"{target}:{port}",
                                })
                                summary[svc_info["severity"]] += 1

        except ImportError:
            scan_status = "partial"
            logger.warning("python-nmap not installed - skipping port scanning")
        except Exception:
            scan_status = "partial"
            logger.exception("Unexpected scanner failure")

        vulnerabilities, summary = finalize_findings(vulnerabilities)
        return {
            "target": target,
            "type": "network",
            "status": scan_status,
            "open_ports": open_ports,
            "vulnerabilities": vulnerabilities,
            "summary": summary,
        }
