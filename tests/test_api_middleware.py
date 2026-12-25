"""Integration tests for request-size enforcement."""
from fastapi.testclient import TestClient

import vapt_tool


def test_api_rejects_oversized_request_body(monkeypatch):
    monkeypatch.setenv("VAPT_API_TOKEN", "test-token-which-is-long-enough-for-tests-123456")
    client = TestClient(vapt_tool.create_app())
    headers = {"Authorization": "Bearer test-token-which-is-long-enough-for-tests-123456"}
    response = client.post(
        "/agent/env-details/parse",
        content=b'{"text":"' + (b"x" * (2 * 1024 * 1024)) + b'"}',
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 413
