"""A guard that makes any real network access from this process fail loudly.

The whole project is a simulation.  Tests and the demo run inside this guard so that "no real network calls" is
something that is checked, not just promised.
"""
from __future__ import annotations

import contextlib
import socket


class RealNetworkAccess(RuntimeError):
    pass


class OfflineGuard:
    def __init__(self) -> None:
        self.attempts: list[str] = []


@contextlib.contextmanager
def offline_guard():
    guard = OfflineGuard()
    names = ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "socketpair")
    saved = {n: getattr(socket, n) for n in names if hasattr(socket, n)}

    def make_denier(name: str):
        def deny(*args, **kwargs):
            guard.attempts.append(name)
            raise RealNetworkAccess(f"socket.{name} called inside the offline simulation")
        return deny

    class DeniedSocket:
        def __init__(self, *args, **kwargs):
            guard.attempts.append("socket")
            raise RealNetworkAccess("socket.socket called inside the offline simulation")

    try:
        for n in saved:
            setattr(socket, n, DeniedSocket if n == "socket" else make_denier(n))
        yield guard
    finally:
        for n, v in saved.items():
            setattr(socket, n, v)
