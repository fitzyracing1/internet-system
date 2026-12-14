import base64
import json
import unittest

from internet_system.quno import x402
from internet_system.quno.x402 import X402Error
from tests.quno_helpers import FAKE_PAYTO, b64, fixture_402, load
from tests.helpers import SimCase


def parse(res):
    return x402.parse_payment_required(res.status, res.headers, res.body)


class PriceTests(SimCase):
    def test_usd_to_atomic(self):
        self.assertEqual(x402.usd_to_atomic("$0.004"), 4000)
        self.assertEqual(x402.usd_to_atomic("0.01"), 10000)
        self.assertEqual(x402.usd_to_atomic("$0"), 0)
        self.assertEqual(x402.usd_to_atomic("$1"), 1_000_000)

    def test_not_representable(self):
        with self.assertRaises(X402Error):
            x402.usd_to_atomic("$0.0000001")

    def test_garbage_and_negative(self):
        for bad in ("abc", "$-1", ""):
            with self.assertRaises(X402Error):
                x402.usd_to_atomic(bad)

    def test_atomic_to_usd(self):
        self.assertEqual(x402.atomic_to_usd(4000), "0.004000")
        self.assertEqual(x402.atomic_to_usd(0), "0.000000")
        self.assertEqual(x402.atomic_to_usd(1_234_567), "1.234567")

    def test_round_trip(self):
        for n in (0, 1, 4000, 5000, 999_999, 12_345_678):
            self.assertEqual(x402.usd_to_atomic(x402.atomic_to_usd(n)), n)


class NetworkTests(SimCase):
    def test_chain_ids(self):
        self.assertEqual(x402.chain_id("eip155:8453"), 8453)
        self.assertEqual(x402.chain_id("base"), 8453)
        self.assertEqual(x402.chain_id("base-sepolia"), 84532)

    def test_unsupported(self):
        for bad in ("solana", "eip155:x", ""):
            with self.assertRaises(X402Error):
                x402.chain_id(bad)

    def test_short_addr(self):
        self.assertEqual(x402.short_addr("0x" + "ab" * 20), "0xabab...abab")


class ParseV2Tests(SimCase):
    def test_recorded_weather_402(self):
        q = parse(fixture_402())
        self.assertEqual(q.version, 2)
        self.assertEqual(len(q.accepts), 1)
        r = q.accepts[0]
        self.assertEqual((r.scheme, r.network, r.amount), ("exact", "eip155:8453", 4000))
        self.assertEqual(r.asset, x402.USDC_ASSETS["eip155:8453"])
        self.assertEqual(r.extra, {"name": "USD Coin", "version": "2"})
        self.assertEqual(r.max_timeout_seconds, 300)
        self.assertEqual(r.amount_usd, "0.004000")
        self.assertTrue(q.resource_url.endswith("/v1/weather/zip/02740"))

    def test_recorded_token_risk_402(self):
        q = parse(fixture_402("token_risk"))
        self.assertEqual(q.accepts[0].amount, 5000)

    def test_pay_to_is_not_in_repr_or_str(self):
        q = parse(fixture_402())
        r = q.accepts[0]
        self.assertNotIn(FAKE_PAYTO, repr(r))
        self.assertNotIn(FAKE_PAYTO, str(q.accepts))
        self.assertEqual(r.pay_to, FAKE_PAYTO)

    def test_header_wins_over_body(self):
        res = fixture_402()
        q = x402.parse_payment_required(402, res.headers, b'{"x402Version":1,"accepts":[]}')
        self.assertEqual(q.version, 2)

    def test_network_alias_normalised(self):
        q = parse(fixture_402(network="base"))
        self.assertEqual(q.accepts[0].network, "eip155:8453")

    def test_error_field(self):
        self.assertEqual(parse(fixture_402()).error, "Payment required")


class ParseV1Tests(SimCase):
    def v1(self, **over):
        a = {"scheme": "exact", "network": "base", "maxAmountRequired": "5000",
             "resource": "https://quno-production.up.railway.app/v1/nasa/donki",
             "description": "d", "mimeType": "application/json", "payTo": FAKE_PAYTO,
             "maxTimeoutSeconds": 60, "asset": x402.USDC_ASSETS["eip155:8453"],
             "extra": {"name": "USD Coin", "version": "2"}}
        a.update(over)
        return json.dumps({"x402Version": 1, "error": "X-PAYMENT header is required", "accepts": [a]}).encode()

    def test_v1_body(self):
        q = x402.parse_payment_required(402, {}, self.v1())
        self.assertEqual(q.version, 1)
        self.assertEqual(q.accepts[0].amount, 5000)
        self.assertEqual(q.accepts[0].network, "eip155:8453")
        self.assertTrue(q.resource_url.endswith("/v1/nasa/donki"))

    def test_v1_timeout(self):
        q = x402.parse_payment_required(402, {}, self.v1())
        self.assertEqual(q.accepts[0].max_timeout_seconds, 60)


class ParseErrorTests(SimCase):
    def expect(self, status=402, headers=None, body=b""):
        with self.assertRaises(X402Error):
            x402.parse_payment_required(status, headers or {}, body)

    def test_not_402(self):
        self.expect(200, {}, b"{}")

    def test_bad_base64(self):
        self.expect(headers={"payment-required": "%%%"})

    def test_base64_not_json(self):
        self.expect(headers={"payment-required": base64.b64encode(b"nope").decode()})

    def test_no_header_no_json(self):
        self.expect(body=b"<html>")

    def test_not_object(self):
        self.expect(headers={"payment-required": b64([1])})

    def test_unsupported_version(self):
        self.expect(headers={"payment-required": b64({"x402Version": 9, "accepts": [{}]})})

    def test_no_accepts(self):
        self.expect(headers={"payment-required": b64({"x402Version": 2, "accepts": []})})

    def _bad(self, **over):
        res = fixture_402(**over)
        self.expect(headers=res.headers)

    def test_bad_amount(self):
        for v in ("abc", "-1", "1.5", None, True):
            self._bad(amount=v)

    def test_bad_pay_to(self):
        self._bad(payTo="0x1234")

    def test_bad_asset(self):
        self._bad(asset="USDC")

    def test_extra_not_object(self):
        self._bad(extra="x")


class SelectTests(SimCase):
    def test_selects_base_usdc_exact(self):
        r = x402.select_requirement(parse(fixture_402()))
        self.assertEqual(r.amount, 4000)

    def test_wrong_network_refused(self):
        with self.assertRaises(X402Error):
            x402.select_requirement(parse(fixture_402(network="eip155:84532")))

    def test_sepolia_when_allowed(self):
        q = parse(fixture_402(network="eip155:84532", asset=x402.USDC_ASSETS["eip155:84532"]))
        self.assertEqual(x402.select_requirement(q, ["eip155:84532"]).network, "eip155:84532")

    def test_unknown_asset_refused(self):
        with self.assertRaises(X402Error):
            x402.select_requirement(parse(fixture_402(asset="0x" + "11" * 20)))

    def test_unknown_asset_allowed_explicitly(self):
        other = "0x" + "11" * 20
        r = x402.select_requirement(parse(fixture_402(asset=other)), extra_assets=[other])
        self.assertEqual(r.asset, other)

    def test_other_scheme_refused(self):
        with self.assertRaises(X402Error):
            x402.select_requirement(parse(fixture_402(scheme="upto")))

    def test_skips_to_second_entry(self):
        res = fixture_402()
        doc = json.loads(base64.b64decode(res.headers["payment-required"]))
        bad = dict(doc["accepts"][0], scheme="upto")
        doc["accepts"] = [bad, doc["accepts"][0]]
        q = x402.parse_payment_required(402, {"payment-required": b64(doc)}, b"")
        self.assertEqual(x402.select_requirement(q).scheme, "exact")

    def test_asset_compare_is_case_insensitive(self):
        a = x402.USDC_ASSETS["eip155:8453"].lower()
        self.assertEqual(x402.select_requirement(parse(fixture_402(asset=a))).asset, a)


class AuthorizationTests(SimCase):
    def setUp(self):
        super().setUp()
        self.req = x402.select_requirement(parse(fixture_402()))
        self.buyer = "0x" + "33" * 20

    def test_fields(self):
        a = x402.new_authorization(self.buyer, self.req, now=1000, nonce=b"\x01" * 32)
        self.assertEqual(a["from"], self.buyer)
        self.assertEqual(a["to"], FAKE_PAYTO)
        self.assertEqual(a["value"], "4000")
        self.assertEqual(a["validAfter"], "400")
        self.assertEqual(a["validBefore"], "1300")
        self.assertEqual(a["nonce"], "0x" + "01" * 32)

    def test_random_nonces_differ(self):
        n = {x402.new_authorization(self.buyer, self.req)["nonce"] for _ in range(20)}
        self.assertEqual(len(n), 20)

    def test_bad_nonce_length(self):
        with self.assertRaises(X402Error):
            x402.new_authorization(self.buyer, self.req, nonce=b"\x00" * 31)

    def test_bad_buyer(self):
        with self.assertRaises(X402Error):
            x402.new_authorization("nope", self.req)

    def test_typed_data_shape(self):
        a = x402.new_authorization(self.buyer, self.req, now=1000, nonce=b"\x02" * 32)
        td = x402.typed_data(a, self.req)
        self.assertEqual(td["primaryType"], "TransferWithAuthorization")
        self.assertEqual(td["domain"], {"name": "USD Coin", "version": "2", "chainId": 8453,
                                        "verifyingContract": x402.USDC_ASSETS["eip155:8453"]})
        self.assertEqual([f["name"] for f in td["types"]["TransferWithAuthorization"]],
                         ["from", "to", "value", "validAfter", "validBefore", "nonce"])
        self.assertEqual(td["message"]["value"], 4000)
        self.assertEqual(td["message"]["nonce"], b"\x02" * 32)

    def test_typed_data_needs_domain_extra(self):
        req = x402.select_requirement(parse(fixture_402(extra={})))
        a = x402.new_authorization(self.buyer, req, now=1000, nonce=b"\x02" * 32)
        with self.assertRaises(X402Error):
            x402.typed_data(a, req)


class HeaderTests(SimCase):
    def setUp(self):
        super().setUp()
        self.q = parse(fixture_402())
        self.req = x402.select_requirement(self.q)
        self.auth = x402.new_authorization("0x" + "33" * 20, self.req, now=1000, nonce=b"\x03" * 32)

    def test_v2_header(self):
        name, val = x402.payment_header(self.q, self.req, self.auth, "0xsig")
        self.assertEqual(name, "PAYMENT-SIGNATURE")
        doc = json.loads(base64.b64decode(val))
        self.assertEqual(doc["x402Version"], 2)
        self.assertEqual(doc["accepted"]["amount"], "4000")
        self.assertEqual(doc["resource"]["url"], self.q.resource_url)
        self.assertEqual(doc["payload"]["signature"], "0xsig")
        self.assertEqual(doc["payload"]["authorization"], self.auth)

    def test_v1_header(self):
        v1 = x402.Quote(1, {"url": "u"}, self.q.accepts)
        name, val = x402.payment_header(v1, self.req, self.auth, "0xsig")
        self.assertEqual(name, "X-PAYMENT")
        doc = json.loads(base64.b64decode(val))
        self.assertEqual((doc["x402Version"], doc["scheme"]), (1, "exact"))
        self.assertEqual(doc["payload"]["authorization"]["value"], "4000")

    def test_settlement_decode(self):
        self.assertEqual(x402.decode_settlement({"payment-response": b64({"success": True})}), {"success": True})
        self.assertEqual(x402.decode_settlement({"x-payment-response": b64({"success": False})}), {"success": False})

    def test_settlement_absent_or_bad(self):
        self.assertIsNone(x402.decode_settlement({}))
        self.assertIsNone(x402.decode_settlement({"payment-response": "%%%"}))
        self.assertIsNone(x402.decode_settlement({"payment-response": b64([1])}))


if __name__ == "__main__":
    unittest.main()
