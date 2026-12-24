#!/usr/bin/env python3
"""Verify two independent API middleware instances share Redis rate-limit state.

Run on the deployed API host with the api-redis extra installed and
VAPT_RATE_LIMIT_REDIS_URL set. Uses a synthetic client identity and sends no
traffic to the public API.
"""
from __future__ import annotations
import asyncio
import os
import secrets
from src.api.rate_limit import APIRateLimitMiddleware

async def invoke(middleware: APIRateLimitMiddleware, identity: str) -> int:
    statuses: list[int] = []
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    async def send(message):
        if message["type"] == "http.response.start":
            statuses.append(message["status"])
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}
    await middleware({"type": "http", "method": "POST", "client": (identity, 12345)}, receive, send)
    return statuses[0]

async def main() -> None:
    redis_url = os.environ.get("VAPT_RATE_LIMIT_REDIS_URL", "").strip()
    if not redis_url:
        raise SystemExit("VAPT_RATE_LIMIT_REDIS_URL must be set")
    # Separate instances model distinct Uvicorn worker processes.
    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    first = APIRateLimitMiddleware(downstream, limit=1, redis_url=redis_url)
    second = APIRateLimitMiddleware(downstream, limit=1, redis_url=redis_url)
    identity = f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(254) + 1}"
    try:
        first_status = await invoke(first, identity)
        second_status = await invoke(second, identity)
        if (first_status, second_status) != (200, 429):
            raise SystemExit(f"Expected (200, 429) from shared counter, got ({first_status}, {second_status})")
        print("PASS: independent middleware instances share Redis counter (200, 429)")
    finally:
        for middleware in (first, second):
            if middleware._redis is not None:
                await middleware._redis.aclose()

if __name__ == "__main__":
    asyncio.run(main())
