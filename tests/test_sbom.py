"""Tests for bounded CycloneDX/SPDX inventory analysis and API behavior."""
import json

import pytest

from src.intel import sbom


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.payload[:limit]


def test_cyclonedx_extracts_versioned_purls_and_deduplicates(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["payload"] = json.loads(request.data)
        return FakeResponse({"results": [
            {"vulns": [{"id": "GHSA-test", "aliases": ["CVE-2024-12345"]}]},
        ]})

    monkeypatch.setattr("src.intel.osv.urlopen", fake_urlopen)
    document = {
        "bomFormat": "CycloneDX",
        "components": [
            {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
            {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
            {"name": "unknown", "purl": "pkg:pypi/unknown"},
        ],
    }
    result = sbom.analyze_sbom(document)
    assert result["queried_count"] == 1
    assert result["skipped_count"] == 1
    assert result["vulnerable_component_count"] == 1
    assert result["components"][0]["vulnerabilities"][0]["cve_ids"] == ["CVE-2024-12345"]
    assert captured["url"] == "https://api.osv.dev/v1/querybatch"
    assert captured["payload"]["queries"][0]["package"]["purl"] == "pkg:pypi/requests@2.31.0"


def test_spdx_extracts_package_url(monkeypatch):
    monkeypatch.setattr(
        "src.intel.osv.urlopen",
        lambda request, timeout: FakeResponse({"results": [{}]}),
    )
    result = sbom.analyze_sbom({
        "spdxVersion": "SPDX-2.3",
        "packages": [{
            "name": "demo",
            "versionInfo": "1.2.3",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:npm/demo@1.2.3",
            }],
        }],
    })
    assert result["format"] == "SPDX"
    assert result["queried_count"] == 1
    assert result["vulnerable_component_count"] == 0


def test_sbom_rejects_unknown_format_and_component_overflow():
    with pytest.raises(ValueError):
        sbom.analyze_sbom({"components": []})
    with pytest.raises(ValueError):
        sbom.analyze_sbom({
            "bomFormat": "CycloneDX",
            "components": [{}] * (sbom.MAX_SBOM_COMPONENTS + 1),
        })


def test_sbom_api_requires_auth_and_accepts_bounded_inventory(monkeypatch):
    from fastapi.testclient import TestClient
    import vapt_tool

    monkeypatch.setenv("VAPT_API_TOKEN", "test-token-which-is-long-enough-for-tests-123456")
    monkeypatch.setattr(
        "src.intel.sbom.query_osv_batch",
        lambda purls: [{
            "source": "OSV.dev",
            "match_count": 0,
            "vulnerabilities": [],
            "note": "test",
        } for _ in purls],
    )
    client = TestClient(vapt_tool.create_app())
    payload = {
        "bomFormat": "CycloneDX",
        "components": [{"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"}],
    }
    denied = client.post("/intel/osv/sbom", json=payload)
    assert denied.status_code == 401
    allowed = client.post(
        "/intel/osv/sbom",
        json=payload,
        headers={"Authorization": "Bearer test-token-which-is-long-enough-for-tests-123456"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["queried_count"] == 1


def test_sbom_api_rejects_oversized_payload(monkeypatch):
    from fastapi.testclient import TestClient
    import vapt_tool

    monkeypatch.setenv("VAPT_API_TOKEN", "test-token-which-is-long-enough-for-tests-123456")
    client = TestClient(vapt_tool.create_app())
    response = client.post(
        "/intel/osv/sbom",
        content=b" " * (1_048_577),
        headers={
            "Authorization": "Bearer test-token-which-is-long-enough-for-tests-123456",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 413
