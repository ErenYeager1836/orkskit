"""Token-bucket rate limiting for the public endpoints (5.2, 9)."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["RateLimiter", "RateLimits"]


@dataclass(frozen=True, slots=True)
class RateLimits:
    per_client_per_minute: float = 30.0
    per_client_burst: int = 10
    global_per_minute: float = 600.0
    global_burst: int = 100
    opaque_factor: float = 0.5
    """Opaque tokens have no checksum pre-filter, so they get a smaller budget (9, 11.13)."""
    max_tracked_clients: int = 100_000


class _Bucket:
    __slots__ = ("tokens", "updated")

    def __init__(self, tokens: float, now: float) -> None:
        self.tokens = tokens
        self.updated = now


class RateLimiter:
    """Per-client and global token buckets, safe to share across threads.

    Memory is bounded: the least recently seen clients are evicted first.
    """

    def __init__(
        self, limits: RateLimits | None = None, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.limits = limits or RateLimits()
        self._clock = clock
        self._lock = threading.Lock()
        self._clients: OrderedDict[str, _Bucket] = OrderedDict()
        self._global = _Bucket(float(self.limits.global_burst), clock())

    @staticmethod
    def _take(bucket: _Bucket, rate_per_s: float, burst: float, now: float, cost: float) -> bool:
        bucket.tokens = min(burst, bucket.tokens + (now - bucket.updated) * rate_per_s)
        bucket.updated = now
        if bucket.tokens >= cost:
            bucket.tokens -= cost
            return True
        return False

    def allow(self, client_id: str, *, opaque: bool = False) -> bool:
        """Spend one request for ``client_id``. Returns False if it is over budget."""
        lim = self.limits
        factor = lim.opaque_factor if opaque else 1.0
        now = self._clock()
        with self._lock:
            bucket = self._clients.get(client_id)
            if bucket is None:
                bucket = _Bucket(float(lim.per_client_burst), now)
                self._clients[client_id] = bucket
                if len(self._clients) > lim.max_tracked_clients:
                    self._clients.popitem(last=False)
            else:
                self._clients.move_to_end(client_id)
            # An opaque request costs more instead of getting a separate bucket,
            # so a client cannot double its budget by mixing formats.
            cost = 1.0 / factor
            if not self._take(
                bucket, lim.per_client_per_minute / 60.0, lim.per_client_burst, now, cost
            ):
                return False
            if not self._take(
                self._global, lim.global_per_minute / 60.0, lim.global_burst, now, 1.0
            ):
                bucket.tokens += cost  # refund: the global limit, not this client, said no
                return False
            return True
