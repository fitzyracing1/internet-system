"""Opt-in live checks against the real Quno service. UNPAID, READ-ONLY.

    QUNO_LIVE=1 python -m pytest live_tests -q

These tests never load a buyer key, never build a payment header and fail if a request
carries one. They fetch the free catalog and receive the 402 quote, nothing more.
"""
import os
import unittest

from internet_system.quno import Policy, QunoClient, UrllibTransport
from internet_system.quno.catalog import DEFAULT_BASE

LIVE = os.environ.get("QUNO_LIVE") == "1"


class NoPaymentTransport:
    def __init__(self, inner):
        self.inner, self.calls = inner, []

    def get(self, url, headers=None):
        bad = [k for k in (headers or {}) if k.lower() in ("payment-signature", "x-payment", "authorization")]
        assert not bad, "live test attempted to send %s" % bad
        self.calls.append(url)
        return self.inner.get(url, headers)


@unittest.skipUnless(LIVE, "set QUNO_LIVE=1 to run live, unpaid, read-only checks against Quno")
class LiveQunoTests(unittest.TestCase):
    def setUp(self):
        host = DEFAULT_BASE.split("//", 1)[1]
        self.tp = NoPaymentTransport(UrllibTransport([host]))
        self.client = QunoClient(DEFAULT_BASE, transport=self.tp, policy=Policy(), signer=None)

    def test_catalog_lists_paid_tools(self):
        names = {t.name for t in self.client.discover()}
        self.assertIn("weather.zip", names)

    def test_weather_402_quote(self):
        o = self.client.buy_need("weather for 02740", dry_run=True)
        self.assertEqual(o.status, "quoted", o.detail)
        q = o.quote_summary()
        self.assertEqual((q["scheme"], q["network"]), ("exact", "eip155:8453"))
        self.assertEqual(q["amount"], "4000")
        self.assertTrue(o.quote.resource_url.startswith(DEFAULT_BASE))

    def test_token_risk_402_quote(self):
        o = self.client.buy_need("honeypot check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", dry_run=True)
        self.assertEqual(o.status, "quoted", o.detail)

    def test_every_paid_route_answers_402_or_a_clean_pre_payment_error(self):
        for t in self.client.discover():
            if "{" in t.path:
                continue
            o = self.client.buy(t, t.path, dry_run=True)
            self.assertIn(o.status, ("quoted", "error"), "%s -> %s %s" % (t.path, o.status, o.detail))

    def test_no_payment_header_was_ever_sent(self):
        self.client.buy_need("weather for 02740", dry_run=True)
        self.assertTrue(self.tp.calls)


if __name__ == "__main__":
    unittest.main()
