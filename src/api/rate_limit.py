"""Small per-process rate limiter for the built-in API.

For multi-worker or multi-instance deployments, enforce limits at the gateway
or use a shared store; this in-memory limiter is defense-in-depth only.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable


class APIRateLimitMiddleware:
    def __init__(
        self, app: Callable[..., Any], limit: int = 60, window_seconds: int = 60
    ) -> None:
        self.app = app
        self.limit = max(1, min(int(limit), 10000))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, int]] = {}

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        identity = client[0] if client else "unknown"
        now = int(time.monotonic())
        window = now // self.window_seconds
        retry_after = self.window_seconds - (now % self.window_seconds)
        allowed = False
        with self._lock:
            previous_window, count = self._windows.get(identity, (window, 0))
            if previous_window != window:
                count = 0
            if count < self.limit:
                self._windows[identity] = (window, count + 1)
                allowed = True
            # Bound memory usage and discard expired client buckets.
            if len(self._windows) > 10000:
                self._windows = {
                    key: value for key, value in self._windows.items()
                    if value[0] == window
                }

        if allowed:
            await self.app(scope, receive, send)
            return

        body = b'{"detail":"Rate limit exceeded. Retry later."}'
        await send({
            "type": "http.response.start",
            "status": 429,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"retry-after", str(retry_after).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})
