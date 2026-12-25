"""Tests for process-local and shared Redis API rate limiting."""
import asyncio
import os
import secrets
import time

import pytest

from src.api.rate_limit import APIRateLimitMiddleware


class FakeRedis:
    def __init__(self, count=None, error=None):
        self.count = count
        self.error = error
        self.calls = []

    async def eval(self, script, key_count, key, ttl):
        self.calls.append((script, key_count, key, ttl))
        if self.error:
            raise self.error
        return self.count


def test_redis_limiter_allows_requests_and_uses_atomic_script():
    called = []
    redis = FakeRedis(count=1)

    async def app(scope, receive, send):
        called.append(True)

    middleware = APIRateLimitMiddleware(app, limit=2)
    middleware._redis = redis

    async def send(message):
        pass

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {"type": "http", "method": "POST", "client": ("192.0.2.1", 1234)}
    asyncio.run(middleware(scope, receive, send))
    assert called == [True]
    assert redis.calls[0][1] == 1
    assert redis.calls[0][3] == 120


def test_redis_limiter_rejects_over_limit():
    redis = FakeRedis(count=3)

    async def app(scope, receive, send):
        raise AssertionError("app must not run")

    middleware = APIRateLimitMiddleware(app, limit=2)
    middleware._redis = redis
    messages = []

    async def send(message):
        messages.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(
        middleware(
            {"type": "http", "method": "POST", "client": ("192.0.2.1", 1234)},
            receive,
            send,
        )
    )
    assert messages[0]["status"] == 429


def test_redis_limiter_fails_closed_when_backend_unavailable():
    redis = FakeRedis(error=ConnectionError("offline"))

    async def app(scope, receive, send):
        raise AssertionError("app must not run")

    middleware = APIRateLimitMiddleware(app, limit=2)
    middleware._redis = redis
    messages = []

    async def send(message):
        messages.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(
        middleware(
            {"type": "http", "method": "POST", "client": ("192.0.2.1", 1234)},
            receive,
            send,
        )
    )
    assert messages[0]["status"] == 503


def test_non_post_requests_bypass_rate_limiter():
    called = []

    async def app(scope, receive, send):
        called.append(scope["method"])

    middleware = APIRateLimitMiddleware(app)

    async def send(message):
        pass

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(
        middleware(
            {"type": "http", "method": "GET", "client": ("192.0.2.1", 1234)},
            receive,
            send,
        )
    )
    assert called == ["GET"]


def test_redis_backend_integration_when_configured():
    """Exercise the actual Redis counter when CI provides a Redis service."""
    redis_url = os.environ.get("VAPT_RATE_LIMIT_REDIS_URL")
    if not redis_url:
        pytest.skip("VAPT_RATE_LIMIT_REDIS_URL is not configured")
    try:
        from redis.asyncio import from_url
    except ImportError:
        pytest.skip("redis package is not installed")

    async def run():
        redis = from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        await redis.ping()
        # Unique synthetic identity: never flush or modify unrelated Redis data.
        identity = f"redis-integration-{secrets.token_hex(8)}"
        window = int(time.time()) // 60
        key = f"vapt:rate-limit:{window}:{identity}"
        middleware = APIRateLimitMiddleware(
            lambda *args: None, limit=1, window_seconds=60
        )
        middleware._redis = redis
        responses = []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        middleware.app = app

        async def send(message):
            responses.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": "http", "method": "POST", "client": (identity, 1234)}
        try:
            await middleware(scope, receive, send)
            first_status = next(
                m["status"]
                for m in responses
                if m["type"] == "http.response.start"
            )
            responses.clear()
            await middleware(scope, receive, send)
            second_status = next(
                m["status"]
                for m in responses
                if m["type"] == "http.response.start"
            )
            assert (first_status, second_status) == (204, 429)
        finally:
            await redis.delete(key)
            await redis.aclose()

    asyncio.run(run())
