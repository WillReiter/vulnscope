import threading

import pytest

from api import limits
from api.limits import LimitError


def test_rate_limit_per_minute_and_day():
    rate = limits.RateLimit(per_minute=2, per_day=3)
    rate.check("a", now=0)
    rate.check("a", now=1)
    with pytest.raises(LimitError) as e:
        rate.check("a", now=2)
    assert e.value.status == 429 and e.value.retry_after == 59
    rate.check("b", now=2)  # another client has its own count
    rate.check("a", now=61)
    with pytest.raises(LimitError):
        rate.check("a", now=200)  # three today
    rate.check("a", now=86401)  # the first one is a day old


def test_rate_limit_off():
    rate = limits.RateLimit(per_minute=0, per_day=0)
    for t in range(100):
        rate.check("a", now=t)


def test_concurrency_queues_then_turns_away():
    turns = limits.Concurrency(max_running=1, max_waiting=1, wait_seconds=5)
    running, release = threading.Event(), threading.Event()

    def hold():
        with turns.turn():
            running.set()
            release.wait()

    holder = threading.Thread(target=hold)
    holder.start()
    running.wait()
    waiter = threading.Thread(target=lambda: turns.turn().__enter__())  # waits for the slot
    waiter.start()
    while turns.waiting == 0:
        pass
    with pytest.raises(LimitError) as e:  # the line is full
        with turns.turn():
            pass
    assert e.value.status == 503
    release.set()
    holder.join()
    waiter.join()


def test_concurrency_times_out():
    turns = limits.Concurrency(max_running=1, max_waiting=2, wait_seconds=0.05)
    with turns.turn():
        with pytest.raises(LimitError, match="timed out"):
            with turns.turn():
                pass
    assert turns.waiting == 0


def test_token_budget():
    budget = limits.TokenBudget(cap=100)
    budget.check()
    budget.add(100)
    with pytest.raises(LimitError):
        budget.check()
    budget.day = "1999-01-01"  # a new day starts the count again
    budget.check()
    off = limits.TokenBudget(cap=0)
    off.add(10**9)
    off.check()


def test_client_key_trusts_only_the_nearest_proxy():
    assert limits.client_key("6.6.6.6, 1.2.3.4", "172.17.0.1") == "1.2.3.4"
    assert limits.client_key(None, "10.0.0.2") == "10.0.0.2"
