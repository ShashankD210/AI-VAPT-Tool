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
