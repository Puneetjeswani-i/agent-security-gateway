"""Speed limits and a daily money limit (M6 part 2).

Two questions the rules in policies.yaml cannot answer, because they look at ONE call:

  1. Is this agent calling the same tool too fast?   -> token bucket, HTTP 429
  2. Has this agent sent too much money today?        -> daily total, HTTP 403

Both counts live in Redis, not in Python variables, so they survive a gateway restart
and are shared when two copies of the gateway run side by side. Each check is one small
Lua script: Redis runs a script start to finish with nothing in between, so two calls
at the same moment can never both read "4 tokens left" and both take one.

Spring twin: Bucket4j with its Redis backend (step 1), and a @Service that runs a
RedisScript<Long> through StringRedisTemplate.execute(...) (steps 2 and 3).

Order in the proxy: speed limit -> rules (policy.py) -> daily money limit -> forward.
"""

import math
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import ROUND_CEILING, Decimal, InvalidOperation
from functools import lru_cache
from typing import Any

from redis.asyncio import Redis
from redis.commands.core import AsyncScript

from asg.config import get_settings

# India has one time zone and no summer time, so a fixed +05:30 is exact. (zoneinfo
# would need the tzdata package on Windows, for no gain.) "Today" means today in India.
IST = timezone(timedelta(hours=5, minutes=30), "IST")

BUCKET_TTL_SECONDS = 60  # an idle bucket refills in 10 s anyway; let Redis forget it
SPEND_TTL_SECONDS = 2 * 24 * 60 * 60  # keep a day's total two days, then Redis deletes it

# Which tools move money, and which argument holds the rupees.
MONEY_TOOLS: dict[str, str] = {"transfer_money": "amount"}


# ---------- step 1: the token bucket, in plain Python (to read and to test) ----------


class TokenBucket:
    """One bucket: holds up to `capacity` tokens, refills `refill_per_second` tokens a second.

    Every call takes one token. No token, no call. A burst of `capacity` calls is fine;
    after that the agent gets one call every 1 / refill_per_second seconds.

    allow(now) takes the time as an argument instead of reading the clock, so a test
    can pass any time it likes (a "fake clock"), like passing a java.time.Clock.
    The gateway itself uses the Redis version below; this one shows the idea.
    """

    def __init__(self, capacity: int, refill_per_second: float, now: float) -> None:
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.tokens = float(capacity)  # a new bucket starts full
        self.ts = now  # when we last refilled

    def allow(self, now: float) -> bool:
        if now > self.ts:  # a clock that goes backwards adds nothing
            refill = (now - self.ts) * self.refill_per_second
            self.tokens = min(self.capacity, self.tokens + refill)
            self.ts = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


# ---------- step 2: the same bucket in Redis, as one Lua script ----------

# KEYS[1] = bucket:{agent}:{tool}   ARGV = capacity, refill per second, now (s), ttl (s)
# Returns {1, 0} when allowed, {0, ms to wait} when not.
TOKEN_BUCKET_LUA = """
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])

local saved = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(saved[1])
local ts = tonumber(saved[2])
if tokens == nil or ts == nil then
  tokens = capacity
  ts = now
end
if now > ts then
  tokens = math.min(capacity, tokens + (now - ts) * rate)
  ts = now
end

local allowed = 0
local wait_ms = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  wait_ms = math.ceil((1 - tokens) / rate * 1000)
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', tostring(ts))
redis.call('EXPIRE', KEYS[1], ttl)
return {allowed, wait_ms}
"""

# ---------- step 3: the daily money limit, also one Lua script ----------

# KEYS[1] = spend:{agent}:{YYYY-MM-DD}   ARGV = amount (paise), limit (paise), ttl (s)
# Returns the new total, or -1 if this amount would go over the limit (nothing changes).
RESERVE_SPEND_LUA = """
local spent = tonumber(redis.call('GET', KEYS[1]) or '0')
local amount = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
if spent + amount > limit then
  return -1
end
local total = redis.call('INCRBY', KEYS[1], amount)
redis.call('EXPIRE', KEYS[1], ARGV[3])
return total
"""


@dataclass(frozen=True)
class RateResult:
    allowed: bool
    retry_after_ms: int  # 0 when allowed

    @property
    def retry_after_seconds(self) -> int:
        """For the Retry-After header, which counts whole seconds (rounded up)."""
        return max(1, math.ceil(self.retry_after_ms / 1000)) if not self.allowed else 0


@dataclass(frozen=True)
class Reservation:
    """Money set aside before a transfer runs. Give it back with Limiter.refund()."""

    key: str  # the day's key it was taken from (a refund after midnight goes to the same day)
    paise: int


def to_paise(rupees: Any) -> int | None:
    """Rupees as a whole number of paise, or None if it is not a positive amount.

    Money is never a float in the limit: 0.1 + 0.2 != 0.3 in floating point, and a
    rounding slip of one paisa a call adds up. Decimal(str(x)) keeps "1200.5" exact
    (like new BigDecimal(String)). A fraction of a paisa rounds UP, so it can never
    sneak under the limit.
    """
    if isinstance(rupees, bool) or not isinstance(rupees, int | float | str):
        return None
    try:
        value = Decimal(str(rupees).strip())
    except InvalidOperation:
        return None
    if not value.is_finite() or value <= 0:
        return None
    return int((value * 100).to_integral_value(rounding=ROUND_CEILING))


def bucket_key(agent: str, tool: str) -> str:
    return f"bucket:{agent}:{tool}"


def spend_key(agent: str, day: date) -> str:
    return f"spend:{agent}:{day.isoformat()}"


def india_today(now: datetime | None = None) -> date:
    """Today's date in India. Pass `now` (aware) in tests to pick the moment."""
    return (now or datetime.now(UTC)).astimezone(IST).date()


class Limiter:
    """The gateway's speed limit and daily money limit, both kept in Redis.

    Spring twin: a @Service with a StringRedisTemplate and two DefaultRedisScript beans.
    """

    def __init__(
        self,
        redis: Redis,
        *,
        capacity: int = 5,
        refill_per_second: float = 0.5,
        daily_limit_paise: int = 10_000_00,  # Rs 10,000
    ) -> None:
        self.redis = redis
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.daily_limit_paise = daily_limit_paise
        # Like redis.register_script(...): the script is sent once and later called by its
        # SHA-1 (EVALSHA). AsyncScript is the type register_script makes on an async client.
        self._bucket = AsyncScript(redis, TOKEN_BUCKET_LUA)
        self._reserve = AsyncScript(redis, RESERVE_SPEND_LUA)

    async def allow_call(self, agent: str, tool: str, now: float) -> RateResult:
        """Step 1 + 2: take one token from this agent's bucket for this tool."""
        args = [self.capacity, self.refill_per_second, now, BUCKET_TTL_SECONDS]
        # redis-py types a script's answer loosely; we know this one is [allowed, wait_ms].
        reply: Any = await self._bucket(keys=[bucket_key(agent, tool)], args=args)
        allowed, wait_ms = reply
        return RateResult(allowed=int(allowed) == 1, retry_after_ms=int(wait_ms))

    async def reserve(
        self, agent: str, paise: int, now: datetime | None = None
    ) -> Reservation | None:
        """Step 3: set `paise` aside for today, or None if that would pass the daily limit."""
        key = spend_key(agent, india_today(now))
        args = [paise, self.daily_limit_paise, SPEND_TTL_SECONDS]
        reply: Any = await self._reserve(keys=[key], args=args)
        total = int(reply)
        return None if total < 0 else Reservation(key=key, paise=paise)

    async def refund(self, reservation: Reservation) -> None:
        """The transfer did not happen: give the money back to today's total."""
        await self.redis.decrby(reservation.key, reservation.paise)

    async def spent_today(self, agent: str, now: datetime | None = None) -> int:
        """How many paise this agent has sent today (for tests and a later admin page)."""
        value = await self.redis.get(spend_key(agent, india_today(now)))
        return int(value or 0)

    async def aclose(self) -> None:
        await self.redis.aclose()


@lru_cache  # one Redis connection pool for the whole app, like a @Bean
def get_limiter() -> Limiter:
    settings = get_settings()
    return Limiter(
        Redis.from_url(settings.redis_url),
        capacity=settings.rate_limit_capacity,
        refill_per_second=settings.rate_limit_refill_per_second,
        daily_limit_paise=settings.daily_limit_paise,
    )
