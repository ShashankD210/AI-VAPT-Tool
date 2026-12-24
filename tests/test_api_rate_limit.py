"""Tests for API request rate limiting."""
from fastapi.testclient import TestClient


def test_api_rate_limit_returns_429_after_configured_limit(monkeypatch):
    import vapt_tool

    monkeypatch.setenv("VAPT_API_RATE_LIMIT", "1")
    monkeypatch.setenv("VAPT_API_TOKEN", "rate-limit-test-token-at-least-32-characters")
    client = TestClient(vapt_tool.create_app())

    first = client.post(
        "/agent/env-details/generate",
        json={},
        headers={"Authorization": "Bearer rate-limit-test-token-at-least-32-characters"},
    )
    second = client.post(
        "/agent/env-details/generate",
        json={},
        headers={"Authorization": "Bearer rate-limit-test-token-at-least-32-characters"},
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
