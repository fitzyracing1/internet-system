import unittest
from collections import namedtuple

from internet_system.net import Internet
from internet_system.offline import offline_guard

Lab = namedtuple("Lab", "inet a b r1 r2 s1 s2 s3")


def make_lab(seed=1, loss=0.0, jitter=0, mtu=1500, latency=(3, 5, 2)):
    """a --s1-- r1 --s3-- r2 --s2-- b   (10.0.1.0/24, 10.0.3.0/30, 10.0.2.0/24)"""
    inet = Internet(seed)
    a, b = inet.host("a"), inet.host("b")
    r1, r2 = inet.router("r1"), inet.router("r2")
    s1 = inet.segment("s1", "10.0.1.0/24", latency=latency[0], loss=loss, jitter=jitter, mtu=mtu)
    s2 = inet.segment("s2", "10.0.2.0/24", latency=latency[1], loss=loss, jitter=jitter, mtu=mtu)
    s3 = inet.segment("s3", "10.0.3.0/30", latency=latency[2], loss=loss, jitter=jitter, mtu=mtu)
    inet.connect(a, s1, "10.0.1.10")
    inet.connect(r1, s1, "10.0.1.1")
    inet.connect(r1, s3, "10.0.3.1")
    inet.connect(r2, s3, "10.0.3.2")
    inet.connect(r2, s2, "10.0.2.1")
    inet.connect(b, s2, "10.0.2.10")
    inet.converge()
    return Lab(inet, a, b, r1, r2, s1, s2, s3)


class SimCase(unittest.TestCase):
    """Every test runs inside the offline guard: a real socket call fails the test."""

    def setUp(self):
        cm = offline_guard()
        self.guard = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def tearDown(self):
        self.assertEqual(self.guard.attempts, [])
