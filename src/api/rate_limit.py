"""POST rate limiting with an in-memory default or shared Redis backend."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable


class APIRateLimitMiddleware:
    def __init__(
        self, app: Callable[..., Any], limit: int = 60, window_seconds: int = 60,
        redis_url: str | None = None,
    ) -> None:
        self.app = app
        self.limit = max(1, min(int(limit), 10000))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, int]] = {}
        self._redis = None
        if redis_url:
            try:
                from redis.asyncio import from_url
            except ImportError as exc:
                raise RuntimeError(
                    "Redis rate limiting requires the 'api-redis' extra: pip install -e '.[api-redis]'"
                ) from exc
            self._redis = from_url(
                redis_url, decode_responses=True,
                socket_connect_timeout=2, socket_timeout=2,
                health_check_interval=30,
            )
        self._redis_script = (
            "local n = redis.call('INCR', KEYS[1]); "
            "if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]); end; "
            "return n"
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        identity = client[0] if client else "unknown"
        now = int(time.time()) if self._redis is not None else int(time.monotonic())
        window = now // self.window_seconds
        retry_after = self.window_seconds - (now % self.window_seconds)

        if self._redis is not None:
            key = f"vapt:rate-limit:{window}:{identity}"
            try:
                count = int(await self._redis.eval(
                    self._redis_script, 1, key, self.window_seconds * 2
                ))
            except Exception:
                body = b'{"detail":"Rate limit backend unavailable; request denied."}'
                await send({
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"retry-after", b"5"),
                    ],
                })
                await send({"type": "http.response.body", "body": body})
                return
            if count <= self.limit:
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
            return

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
