"""Version-specific vulnerability lookup through the OSV.dev public API.

This module only queries an explicit package ecosystem/name/version supplied
by the caller. It does not fingerprint remote hosts or infer package versions.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_ALLOWED_ECOSYSTEMS = {
    "Alpine", "Android", "crates.io", "CRAN", "Debian", "Go", "Hex",
    "Linux", "Maven", "npm", "NuGet", "Packagist", "Pub", "PyPI",
    "RubyGems",
}


class OsvQueryError(RuntimeError):
    """Raised when OSV cannot be queried or returns invalid data."""


def _validate_package(ecosystem: str, name: str, version: str) -> None:
    if ecosystem not in _ALLOWED_ECOSYSTEMS:
        raise ValueError("Unsupported ecosystem")
    for label, value in (("name", name), ("version", version)):
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValueError(f"Package {label} must be 1-256 characters")
        if any(ord(char) < 32 for char in value):
            raise ValueError(f"Package {label} contains control characters")


def normalize_osv_response(payload: dict[str, Any]) -> dict[str, Any]:
    """Return compact, JSON-safe vulnerability metadata from OSV results."""
    results = payload.get("vulns", [])
    if not isinstance(results, list):
        raise OsvQueryError("OSV response has an invalid 'vulns' field")
    findings = []
    for item in results[:100]:
        if not isinstance(item, dict):
            continue
        aliases = item.get("aliases", [])
        references = item.get("references", [])
        findings.append({
            "id": str(item.get("id", "")),
            "cve_ids": sorted({
                str(alias) for alias in aliases
                if isinstance(alias, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", alias)
            }),
            "summary": str(item.get("summary") or item.get("details") or "")[:1000],
            "modified": item.get("modified"),
            "references": [
                ref["url"] for ref in references
                if isinstance(ref, dict)
                and isinstance(ref.get("url"), str)
                and ref["url"].startswith("https://")
            ][:10],
        })
    return {
        "source": "OSV.dev",
        "match_count": len(findings),
        "vulnerabilities": findings,
        "note": "Version-based advisory matches require validation against vendor advisories and the deployed build.",
    }


def query_osv(ecosystem: str, name: str, version: str) -> dict[str, Any]:
    """Query OSV for one exact package version, using a fixed HTTPS endpoint."""
    _validate_package(ecosystem, name, version)
    body = json.dumps({
        "package": {"ecosystem": ecosystem, "name": name},
        "version": version,
    }).encode("utf-8")
    request = Request(
        OSV_QUERY_URL,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=8) as response:
            if response.status != 200:
                raise OsvQueryError(f"OSV returned HTTP {response.status}")
            payload = json.loads(response.read(2_000_000).decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise OsvQueryError("OSV service is temporarily unavailable") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OsvQueryError("OSV returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise OsvQueryError("OSV returned an unexpected response")
    return normalize_osv_response(payload)


OSV_BATCH_QUERY_URL = "https://api.osv.dev/v1/querybatch"


def query_osv_batch(package_urls: list[str]) -> list[dict[str, Any]]:
    """Query OSV for up to 500 exact package URLs in one bounded batch."""
    if not isinstance(package_urls, list) or not 1 <= len(package_urls) <= 500:
        raise ValueError("package_urls must contain 1-500 package URLs")
    for purl in package_urls:
        if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 2048:
            raise ValueError("Invalid package URL")
    body = json.dumps({
        "queries": [{"package": {"purl": purl}} for purl in package_urls]
    }).encode("utf-8")
    request = Request(
        OSV_BATCH_QUERY_URL,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            if response.status != 200:
                raise OsvQueryError(f"OSV returned HTTP {response.status}")
            payload = json.loads(response.read(4_000_000).decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise OsvQueryError("OSV service is temporarily unavailable") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OsvQueryError("OSV returned invalid JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise OsvQueryError("OSV returned an unexpected batch response")
    results = payload["results"]
    if len(results) != len(package_urls):
        raise OsvQueryError("OSV returned a mismatched batch result count")
    normalized = []
    for item in results:
        if item is None:
            item = {}
        if not isinstance(item, dict):
            raise OsvQueryError("OSV returned an invalid batch result")
        normalized.append(normalize_osv_response(item))
    return normalized
