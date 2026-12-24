"""Tests for API authentication and scope enforcement."""
import pytest

from src.api.security import authorization_matches, configured_scan_targets, is_target_allowed


def test_bearer_token_requires_exact_match():
    assert authorization_matches("Bearer secret", "secret")
    assert authorization_matches("bearer secret", "secret")
    assert not authorization_matches("Bearer wrong", "secret")
    assert not authorization_matches("Basic secret", "secret")
    assert not authorization_matches(None, "secret")
    assert not authorization_matches("Bearer secret", "")


@pytest.mark.parametrize(
    ("target", "scan_type", "allowlist", "expected"),
    [
        ("https://EXAMPLE.com:8443/path", "web", ["example.com"], True),
        ("https://sub.example.com", "web", ["example.com"], False),
        ("https://user:pass@example.com", "web", ["example.com"], False),
        ("ftp://example.com", "web", ["example.com"], False),
        ("192.0.2.10", "network", ["192.0.2.10"], True),
        ("192.0.2.10/24", "network", ["192.0.2.10/24"], False),
        ("s3://approved-bucket/reports", "cloud", ["approved-bucket"], True),
        ("approved-bucket", "cloud", ["approved-bucket"], True),
        ("*", "cloud", ["*"], False),
    ],
)
def test_exact_target_scope(target, scan_type, allowlist, expected):
    assert is_target_allowed(target, scan_type, allowlist) is expected


def test_scope_is_empty_by_default():
    assert not is_target_allowed("https://example.com", "web", [])


def test_scan_api_requires_authentication_and_explicit_scope(monkeypatch):
    from fastapi.testclient import TestClient
    import vapt_tool

    monkeypatch.setenv("VAPT_API_TOKEN", "test-token-which-is-long-enough-for-tests-123456")
    monkeypatch.setenv("VAPT_SCAN_ALLOWED_TARGETS", "approved.example")

    class FakeScanner:
        def run(self, target):
            return {"target": target, "status": "completed"}

    monkeypatch.setattr(vapt_tool, "_get_scanner", lambda scan_type: FakeScanner)
    client = TestClient(vapt_tool.create_app())

    unauthorized = client.post(
        "/scan", json={"target": "https://approved.example", "type": "web"}
    )
    assert unauthorized.status_code == 401

    out_of_scope = client.post(
        "/scan",
        json={"target": "https://other.example", "type": "web"},
        headers={"Authorization": "Bearer test-token-which-is-long-enough-for-tests-123456"},
    )
    assert out_of_scope.status_code == 403

    allowed = client.post(
        "/scan",
        json={"target": "https://approved.example/path", "type": "web"},
        headers={"Authorization": "Bearer test-token-which-is-long-enough-for-tests-123456"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "completed"


def test_operational_api_is_disabled_without_token(monkeypatch):
    from fastapi.testclient import TestClient
    import vapt_tool

    monkeypatch.delenv("VAPT_API_TOKEN", raising=False)
    client = TestClient(vapt_tool.create_app())
    response = client.post("/agent/env-details/generate", json={})
    assert response.status_code == 503



def test_configured_scan_targets_environment_override_and_fallback():
    assert configured_scan_targets(["yaml.example"], " env.example,other.example ") == ["env.example", "other.example"]
    assert configured_scan_targets(["yaml.example"], "") == ["yaml.example"]
    assert configured_scan_targets("yaml.example,second.example") == ["yaml.example", "second.example"]
