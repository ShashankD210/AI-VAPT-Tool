"""Structured JSON logging configuration for the VAPT tool."""
from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any


class JsonFormatter(logging.Formatter):
    """Format log records as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if hasattr(record, "request_id"):
            payload["request_id"] = record.request_id
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logger(name: str = "vapt", log_file: str | None = None, level: int = logging.INFO) -> logging.Logger:
    """Configure an idempotent logger with JSON console and optional rotating file output."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    formatter = JsonFormatter()

    if not any(getattr(handler, "_vapt_json_handler", False) and getattr(handler, "stream", None) is sys.stdout for handler in logger.handlers):
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(formatter)
        console._vapt_json_handler = True  # type: ignore[attr-defined]
        logger.addHandler(console)

    if log_file and not any(getattr(handler, "baseFilename", None) == os.path.abspath(log_file) for handler in logger.handlers):
        file_handler = RotatingFileHandler(log_file, maxBytes=10 * 1024 * 1024, backupCount=5)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
