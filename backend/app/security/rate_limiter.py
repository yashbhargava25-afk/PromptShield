import time
import uuid
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RateLimitResult:
    """Result of a sliding-window rate limit check."""

    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int


class SlidingWindowRateLimiter:
    """Redis sorted-set sliding-window rate limiter enforcing RPM per API key."""

    def __init__(self, window_seconds: int = 60, key_prefix: str = "ps:ratelimit") -> None:
        self._window_seconds = window_seconds
        self._key_prefix = key_prefix

    async def check_rate_limit(
        self,
        redis_client: Any,
        api_key_id: str,
        limit_rpm: int,
    ) -> RateLimitResult:
        """
        Enforce `limit_rpm` requests over a 60-second sliding window using
        ZREMRANGEBYSCORE + ZADD + ZCARD in a Redis sorted set.
        """
        now_ms = int(time.time() * 1000)
        window_start_ms = now_ms - (self._window_seconds * 1000)
        redis_key = f"{self._key_prefix}:{api_key_id}"
        member = f"{now_ms}:{uuid.uuid4().hex}"

        async with redis_client.pipeline(transaction=True) as pipe:
            pipe.zremrangebyscore(redis_key, "-inf", window_start_ms)
            pipe.zadd(redis_key, {member: now_ms})
            pipe.zcard(redis_key)
            pipe.expire(redis_key, self._window_seconds + 5)
            _, _, current_count, _ = await pipe.execute()

        count = int(current_count)
        if count > limit_rpm:
            await redis_client.zrem(redis_key, member)
            return RateLimitResult(
                allowed=False,
                limit=limit_rpm,
                remaining=0,
                reset_after_seconds=self._window_seconds,
            )

        return RateLimitResult(
            allowed=True,
            limit=limit_rpm,
            remaining=max(0, limit_rpm - count),
            reset_after_seconds=self._window_seconds,
        )


rate_limiter = SlidingWindowRateLimiter()
