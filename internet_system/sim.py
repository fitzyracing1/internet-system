"""Discrete-event core: a virtual clock, futures and generator tasks.

Nothing here touches wall-clock time, threads or real sockets.  Time only moves when the event loop pops an event,
so a run is a pure function of its inputs and its seed.

Services are written as plain functions or as generators that ``yield`` futures (a tiny coroutine style):

    def handler(req):
        resp = yield client.get("http://memory.sys.net/facts")
        return Response(200, body=resp.body)
"""
from __future__ import annotations

import heapq
import itertools
from typing import Any, Callable, Generator, Optional


class SimError(Exception):
    """Base class for every error the simulator raises."""


class SimStalled(SimError):
    """The event queue is empty but the awaited result never arrived."""


class SimTimeout(SimError):
    """The awaited result did not arrive within the allowed virtual time."""


class SimRunaway(SimError):
    """Too many events were processed (an infinite loop in a service)."""


class Timer:
    __slots__ = ("when", "fn", "args", "cancelled")

    def __init__(self, when: int, fn: Callable, args: tuple):
        self.when, self.fn, self.args, self.cancelled = when, fn, args, False

    def cancel(self) -> None:
        self.cancelled = True


class Clock:
    """Virtual time in integer milliseconds plus an ordered event queue (ties broken by insertion order)."""

    def __init__(self) -> None:
        self.now = 0
        self._heap: list[tuple[int, int, Timer]] = []
        self._seq = itertools.count()
        self.events_run = 0

    def schedule(self, delay_ms: int, fn: Callable, *args: Any) -> Timer:
        if delay_ms < 0:
            raise ValueError("negative delay")
        t = Timer(self.now + int(delay_ms), fn, args)
        heapq.heappush(self._heap, (t.when, next(self._seq), t))
        return t

    def pending(self) -> int:
        return sum(1 for _, _, t in self._heap if not t.cancelled)

    def step(self) -> bool:
        """Run the next live event.  False when the queue is empty."""
        while self._heap:
            when, _, t = heapq.heappop(self._heap)
            if t.cancelled:
                continue
            self.now = when
            self.events_run += 1
            t.fn(*t.args)
            return True
        return False

    def run_for(self, ms: int, max_events: int = 2_000_000) -> None:
        """Advance virtual time by ``ms``, running every event that falls in the window."""
        end = self.now + ms
        n = 0
        while self._heap:
            while self._heap and self._heap[0][2].cancelled:
                heapq.heappop(self._heap)
            if not self._heap or self._heap[0][0] > end:
                break
            self.step()
            n += 1
            if n > max_events:
                raise SimRunaway("too many events")
        self.now = max(self.now, end)

    def run_until(self, done: Callable[[], bool], timeout_ms: int = 120_000, max_events: int = 2_000_000) -> None:
        deadline = self.now + timeout_ms
        n = 0
        while not done():
            while self._heap and self._heap[0][2].cancelled:
                heapq.heappop(self._heap)
            if not self._heap:
                raise SimStalled("nothing left to run and the result never arrived")
            if self._heap[0][0] > deadline:
                self.now = deadline
                raise SimTimeout(f"no result within {timeout_ms} ms of virtual time")
            self.step()
            n += 1
            if n > max_events:
                raise SimRunaway("too many events")


class Future:
    """A one-shot result.  Callbacks run synchronously when it resolves."""

    __slots__ = ("done", "value", "error", "_cbs")

    def __init__(self) -> None:
        self.done = False
        self.value: Any = None
        self.error: Optional[BaseException] = None
        self._cbs: list[Callable[["Future"], None]] = []

    def set_result(self, value: Any = None) -> bool:
        if self.done:
            return False
        self.done, self.value = True, value
        self._fire()
        return True

    def set_error(self, error: BaseException) -> bool:
        if self.done:
            return False
        self.done, self.error = True, error
        self._fire()
        return True

    def _fire(self) -> None:
        cbs, self._cbs = self._cbs, []
        for cb in cbs:
            cb(self)

    def add_done_callback(self, cb: Callable[["Future"], None]) -> None:
        if self.done:
            cb(self)
        else:
            self._cbs.append(cb)

    def result(self) -> Any:
        if not self.done:
            raise SimError("future is not done")
        if self.error is not None:
            raise self.error
        return self.value


def resolved(value: Any = None) -> Future:
    f = Future()
    f.set_result(value)
    return f


def failed(error: BaseException) -> Future:
    f = Future()
    f.set_error(error)
    return f


def spawn(gen: Generator) -> Future:
    """Drive a generator that yields futures.  Its return value resolves the returned future."""
    out = Future()

    def advance(send: Any = None, throw: Optional[BaseException] = None) -> None:
        try:
            while True:
                try:
                    awaited = gen.throw(throw) if throw is not None else gen.send(send)
                except StopIteration as stop:
                    out.set_result(stop.value)
                    return
                except BaseException as exc:  # the task failed
                    out.set_error(exc)
                    return
                throw = None
                if not isinstance(awaited, Future):
                    out.set_error(SimError(f"a task may only yield futures, got {type(awaited).__name__}"))
                    return
                if awaited.done:  # resolve inline, no stack growth for long chains of ready futures
                    if awaited.error is not None:
                        throw = awaited.error
                    else:
                        send = awaited.value
                    continue

                def resume(f: Future) -> None:
                    if f.error is not None:
                        advance(None, f.error)
                    else:
                        advance(f.value)

                awaited.add_done_callback(resume)
                return
        finally:
            pass

    advance()
    return out


def is_generator(x: Any) -> bool:
    return hasattr(x, "send") and hasattr(x, "throw")


def sleep(clock: Clock, ms: int) -> Future:
    f = Future()
    clock.schedule(ms, f.set_result, None)
    return f


def with_timeout(clock: Clock, fut: Future, ms: int, error: BaseException) -> Future:
    """A future that mirrors ``fut`` but fails with ``error`` after ``ms`` of virtual time."""
    out = Future()
    timer = clock.schedule(ms, out.set_error, error)

    def done(f: Future) -> None:
        timer.cancel()
        if f.error is not None:
            out.set_error(f.error)
        else:
            out.set_result(f.value)

    fut.add_done_callback(done)
    return out
