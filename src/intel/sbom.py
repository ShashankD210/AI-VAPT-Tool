"""Bounded CycloneDX/SPDX JSON parsing and OSV batch enrichment."""
from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from src.intel.osv import OsvQueryError, query_osv_batch

MAX_SBOM_COMPONENTS = 500
SUPPORTED_PURL_TYPES = {
    "apk", "cargo", "cran", "gem", "golang", "hex", "maven",
    "npm", "nuget", "pypi", "pub", "deb",
}


def _validated_purl(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 2048 or not value.startswith("pkg:"):
        return None
    core = value[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in core:
        return None
    package_type, path = core.split("/", 1)
    if package_type.lower() not in SUPPORTED_PURL_TYPES or not path:
        return None
    package_part = path.rsplit("/", 1)[-1]
    if "@" not in package_part:
        return None
    name, version = package_part.rsplit("@", 1)
    if not unquote(name).strip() or not unquote(version).strip():
        return None
    if any(ord(char) < 32 for char in value):
        return None
    return value


def _cyclonedx_packages(document: dict[str, Any]) -> list[dict[str, Any]]:
    components = document.get("components", [])
    if not isinstance(components, list):
        raise ValueError("CycloneDX components must be an array")
    metadata = document.get("metadata", {})
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        components = [metadata["component"]] + components
    return components


def _spdx_packages(document: dict[str, Any]) -> list[dict[str, Any]]:
    packages = document.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("SPDX packages must be an array")
    normalized = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        purl = None
        for ref in package.get("externalRefs", []) if isinstance(package.get("externalRefs", []), list) else []:
            if not isinstance(ref, dict):
                continue
            if str(ref.get("referenceType", "")).lower() in {"purl", "package-url"}:
                purl = ref.get("referenceLocator")
                break
        normalized.append({"name": package.get("name"), "version": package.get("versionInfo"), "purl": purl})
    return normalized


def analyze_sbom(document: dict[str, Any], format_hint: str | None = None) -> dict[str, Any]:
    """Extract versioned packages from CycloneDX or SPDX JSON and query OSV."""
    if not isinstance(document, dict):
        raise ValueError("SBOM document must be a JSON object")
    fmt = (format_hint or document.get("bomFormat") or ("spdx" if "spdxVersion" in document else "")).lower()
    if fmt == "cyclonedx":
        packages = _cyclonedx_packages(document)
        detected_format = "CycloneDX"
    elif fmt in {"spdx", "spdx-json"}:
        packages = _spdx_packages(document)
        detected_format = "SPDX"
    else:
        raise ValueError("SBOM format must be CycloneDX or SPDX JSON")
    if len(packages) > MAX_SBOM_COMPONENTS:
        raise ValueError(f"SBOM exceeds the {MAX_SBOM_COMPONENTS}-component limit")

    extracted = []
    skipped = 0
    seen = set()
    for package in packages:
        if not isinstance(package, dict):
            skipped += 1
            continue
        purl = _validated_purl(package.get("purl"))
        if not purl:
            skipped += 1
            continue
        if purl in seen:
            continue
        seen.add(purl)
        extracted.append({
            "name": str(package.get("name") or purl),
            "version": str(package.get("version") or ""),
            "purl": purl,
        })
    if not extracted:
        return {
            "source": "OSV.dev",
            "format": detected_format,
            "component_count": len(packages),
            "queried_count": 0,
            "skipped_count": skipped,
            "vulnerable_component_count": 0,
            "components": [],
            "note": "Only versioned packages with supported Package URLs can be checked.",
        }

    matches = query_osv_batch([item["purl"] for item in extracted])
    components = []
    vulnerable_count = 0
    for package, result in zip(extracted, matches):
        vulnerable = result["match_count"] > 0
        vulnerable_count += int(vulnerable)
        components.append({**package, "vulnerable": vulnerable, **result})
    return {
        "source": "OSV.dev",
        "format": detected_format,
        "component_count": len(packages),
        "queried_count": len(components),
        "skipped_count": skipped,
        "vulnerable_component_count": vulnerable_count,
        "components": components,
        "note": "OSV version matches are advisory signals, not proof of exploitability. Validate package provenance, distro backports, and deployed artifacts.",
    }
