"""Tests for structured logging output."""
import json
import logging

from src.utils.logger import JsonFormatter


def test_json_formatter_emits_parseable_structured_record():
    record = logging.LogRecord("vapt.test", logging.WARNING, __file__, 12, "scanner failed: %s", ("timeout",), None)
    payload = json.loads(JsonFormatter().format(record))
    assert payload["level"] == "WARNING"
    assert payload["logger"] == "vapt.test"
    assert payload["message"] == "scanner failed: timeout"
    assert payload["timestamp"].endswith("+00:00")


def test_json_formatter_includes_request_context_without_secrets():
    record = logging.LogRecord("vapt.http", logging.INFO, __file__, 20, "http_request_complete", (), None)
    record.request_id = "request-123"
    record.method = "POST"
    record.path = "/scan"
    record.status_code = 200
    record.duration_ms = 12.5
    payload = json.loads(JsonFormatter().format(record))
    assert payload["request_id"] == "request-123"
    assert payload["method"] == "POST"
    assert payload["path"] == "/scan"
    assert payload["status_code"] == 200
    assert payload["duration_ms"] == 12.5
    assert "authorization" not in payload
