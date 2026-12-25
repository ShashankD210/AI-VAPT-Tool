"""Structured JSON logging configuration for the VAPT tool."""
from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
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
        for field in ("request_id", "method", "path", "status_code", "duration_ms"):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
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



class RequestLoggingMiddleware:
    """Log HTTP request outcomes without exposing bodies, credentials, or query strings."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.logger = setup_logger("vapt.http")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        started = time.monotonic()
        status_code = 500

        async def send_with_status(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_with_status)
        except Exception:
            self.logger.exception(
                "http_request_failed",
                extra={"request_id": request_id},
            )
            raise
        finally:
            self.logger.info(
                "http_request_complete",
                extra={
                    "request_id": request_id,
                    "method": scope.get("method", ""),
                    "path": scope.get("path", ""),
                    "status_code": status_code,
                    "duration_ms": round((time.monotonic() - started) * 1000, 2),
                },
            )
