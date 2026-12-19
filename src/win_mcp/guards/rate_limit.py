"""令牌桶限流（进程内，单用户自用足够）。

默认限额：只读 120/min、写 60/min、执行 30/min；超限映射到 MCP -32300。
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from .policy import RateLimits

READ = "read"
WRITE = "write"
EXEC = "exec"


class RateLimitedError(Exception):
    def __init__(self, bucket: str, retry_after: float) -> None:
        super().__init__(f"{bucket} 速率超限，请 {retry_after:.1f}s 后重试")
        self.bucket = bucket
        self.retry_after = retry_after


@dataclass
class _Bucket:
    capacity: float
    tokens: float
    refill_per_second: float
    updated_at: float


class RateLimiter:
    def __init__(self, limits: RateLimits) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, _Bucket] = {}
        self._limits = {
            READ: limits.read_per_minute,
            WRITE: limits.write_per_minute,
            EXEC: limits.exec_per_minute,
        }

    def _bucket(self, name: str) -> _Bucket:
        bucket = self._buckets.get(name)
        if bucket is None:
            capacity = float(max(1, self._limits.get(name, 60)))
            bucket = _Bucket(
                capacity=capacity,
                tokens=capacity,
                refill_per_second=capacity / 60.0,
                updated_at=time.monotonic(),
            )
            self._buckets[name] = bucket
        return bucket

    def update_limits(self, limits: RateLimits) -> None:
        """热加载策略后同步更新各桶容量与补充速率。"""
        with self._lock:
            self._limits = {
                READ: limits.read_per_minute,
                WRITE: limits.write_per_minute,
                EXEC: limits.exec_per_minute,
            }
            now = time.monotonic()
            for name, bucket in self._buckets.items():
                new_cap = float(max(1, self._limits.get(name, 60)))
                elapsed = max(0.0, now - bucket.updated_at)
                bucket.tokens = min(new_cap, bucket.tokens + elapsed * bucket.refill_per_second)
                bucket.capacity = new_cap
                bucket.refill_per_second = new_cap / 60.0
                bucket.updated_at = now

    def acquire(self, name: str) -> None:
        with self._lock:
            bucket = self._bucket(name)
            now = time.monotonic()
            elapsed = now - bucket.updated_at
            if elapsed > 0:
                bucket.tokens = min(bucket.capacity, bucket.tokens + elapsed * bucket.refill_per_second)
                bucket.updated_at = now
            if bucket.tokens < 1.0:
                retry_after = (1.0 - bucket.tokens) / bucket.refill_per_second
                raise RateLimitedError(name, retry_after)
            bucket.tokens -= 1.0
