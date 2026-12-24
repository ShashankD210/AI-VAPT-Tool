"""Tests for version-specific OSV vulnerability intelligence."""
import json
from io import BytesIO
from unittest.mock import patch

import pytest

from src.intel.osv import OsvQueryError, normalize_osv_response, query_osv


def test_normalize_osv_filters_cve_aliases_and_non_https_references():
    result = normalize_osv_response({
        "vulns": [{
            "id": "GHSA-test",
            "aliases": ["CVE-2025-12345", "NOT-A-CVE"],
            "summary": "Example advisory",
            "references": [
                {"url": "https://example.test/advisory"},
                {"url": "http://unsafe.test/"},
            ],
        }]
    })
    assert result["match_count"] == 1
    assert result["vulnerabilities"][0]["cve_ids"] == ["CVE-2025-12345"]
    assert result["vulnerabilities"][0]["references"] == ["https://example.test/advisory"]


def test_query_osv_posts_exact_package_coordinates():
    payload = {"vulns": [{"id": "GHSA-example", "aliases": ["CVE-2025-12345"]}]}

    class FakeResponse:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, limit):
            return json.dumps(payload).encode()

    with patch("src.intel.osv.urlopen", return_value=FakeResponse()) as mocked:
        result = query_osv("PyPI", "requests", "2.31.0")

    request = mocked.call_args.args[0]
    sent = json.loads(request.data)
    assert sent == {
        "package": {"ecosystem": "PyPI", "name": "requests"},
        "version": "2.31.0",
    }
    assert result["match_count"] == 1
    assert mocked.call_args.kwargs["timeout"] == 8


def test_query_osv_rejects_untrusted_ecosystem_or_empty_version():
    with pytest.raises(ValueError):
        query_osv("Unknown", "package", "1.0")
    with pytest.raises(ValueError):
        query_osv("PyPI", "package", "")


def test_query_osv_converts_network_errors_to_safe_error():
    with patch("src.intel.osv.urlopen", side_effect=TimeoutError):
        with pytest.raises(OsvQueryError, match="temporarily unavailable"):
            query_osv("PyPI", "requests", "2.31.0")


def test_authenticated_osv_api_endpoint(monkeypatch):
    from fastapi.testclient import TestClient
    import src.intel.osv
    import vapt_tool

    token = "osv-api-test-token-longer-than-32-characters"
    monkeypatch.setenv("VAPT_API_TOKEN", token)
    expected = {
        "source": "OSV.dev",
        "match_count": 0,
        "vulnerabilities": [],
        "note": "test response",
    }
    monkeypatch.setattr(src.intel.osv, "query_osv", lambda ecosystem, name, version: expected)
    client = TestClient(vapt_tool.create_app())

    denied = client.post(
        "/intel/osv/query",
        json={"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
    )
    assert denied.status_code == 401

    allowed = client.post(
        "/intel/osv/query",
        json={"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert allowed.status_code == 200
    assert allowed.json() == expected
