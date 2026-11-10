"""Limits for the public demo (Phase 4, step 5), each off unless its variable is set (the demo
compose profile sets them).

The model runs on one home GPU, so the limit that matters is how many questions it works on at
once (MAX_CONCURRENT, with MAX_WAITING more queued); the per-client rates (RATE_PER_MINUTE,
RATE_PER_DAY) stop one visitor from taking every turn. DAILY_TOKEN_CAP is the spend cap: it
counts only a paid provider's tokens (llm_provider: anthropic), since a local model's cost
nothing. Counts live in memory and reset when the API restarts.
"""

import os
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import UTC, datetime


def env_int(name: str) -> int:
    return int(os.environ.get(name) or 0)  # unset or 0: off


class LimitError(Exception):
    def __init__(self, status: int, detail: str, retry_after: int | None = None):
        super().__init__(detail)
        self.status, self.detail, self.retry_after = status, detail, retry_after


class RateLimit:
    """At most per_minute and per_day requests per client, over sliding windows."""

    def __init__(self, per_minute: int, per_day: int):
        self.windows = [(60, per_minute), (86400, per_day)]
        self.seen: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, client: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self.lock:
            times = self.seen[client]
            while times and times[0] <= now - 86400:
                times.popleft()
            for seconds, limit in self.windows:
                recent = [t for t in times if t > now - seconds]
                if limit and len(recent) >= limit:
                    wait = int(recent[0] + seconds - now) + 1
                    raise LimitError(429, f"Limit of {limit} questions per {seconds}s", wait)
            times.append(now)


class Concurrency:
    """At most max_running questions at once; up to max_waiting more wait for a turn."""

    def __init__(self, max_running: int, max_waiting: int, wait_seconds: float = 120):
        self.slots = threading.BoundedSemaphore(max_running) if max_running else None
        self.max_waiting, self.wait_seconds = max_waiting, wait_seconds
        self.waiting = 0
        self.lock = threading.Lock()

    @contextmanager
    def turn(self):
        if self.slots is None:
            yield
            return
        with self.lock:
            if self.waiting >= self.max_waiting:
                raise LimitError(503, "Busy: too many questions in line, try again shortly", 30)
            self.waiting += 1  # until it has a slot
        try:
            got = self.slots.acquire(timeout=self.wait_seconds)
        finally:
            with self.lock:
                self.waiting -= 1
        if not got:
            raise LimitError(503, "Busy: timed out waiting for a turn", 30)
        try:
            yield
        finally:
            self.slots.release()


class TokenBudget:
    """At most cap tokens (input plus output) a UTC day on a paid provider."""

    def __init__(self, cap: int):
        self.cap, self.day, self.spent = cap, "", 0
        self.lock = threading.Lock()

    def today(self) -> str:
        return f"{datetime.now(UTC):%Y-%m-%d}"

    def check(self) -> None:
        with self.lock:
            if self.day != self.today():
                self.day, self.spent = self.today(), 0
            if self.cap and self.spent >= self.cap:
                raise LimitError(503, "The demo's daily budget is used up; back tomorrow")

    def add(self, tokens: int) -> None:
        with self.lock:
            self.spent += tokens


def client_key(forwarded_for: str | None, host: str | None) -> str:
    """The client's address. Behind Tailscale Funnel the API sees the proxy's address, so the
    last X-Forwarded-For entry (added by the proxy nearest us) is the visitor's; earlier entries
    could be anything a client sent."""
    if forwarded_for:
        return forwarded_for.rsplit(",", 1)[-1].strip()
    return host or "unknown"
