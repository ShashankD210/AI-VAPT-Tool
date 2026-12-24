"""Tests for API authentication and scope enforcement."""
import pytest

from src.api.security import authorization_matches, is_target_allowed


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
