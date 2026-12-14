import base64
import json
import os
import tempfile
import unittest

from internet_system.quno import BuyerSigner, KillSwitch, Policy, QunoClient
from internet_system.quno.ledger import ActivityLog
from internet_system.quno.transport import HttpResult, TransportError
from tests.quno_helpers import (BASE, QunoCase, b64, catalog_doc, fixture_402, json_result,
                                needs_signer, settlement_header, throwaway_key, tool)

ZIP = BASE + "/v1/weather/zip/02740"
TOKEN_RISK = "/v1/token/base/0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913/risk"


def weather_tool():
    return tool("/v1/weather/zip/{zip}")


class DiscoverTests(QunoCase):
    def test_discover_reads_catalog_once(self):
        c = self.client()
        c.discover()
        c.discover()
        self.assertEqual([u for u, _ in self.tp.calls], [BASE + "/v1/catalog"])

    def test_refresh(self):
        c = self.client()
        c.discover()
        c.discover(refresh=True)
        self.assertEqual(len(self.tp.calls), 2)

    def test_catalog_error_status(self):
        c = self.client(by_url={BASE + "/v1/catalog": HttpResult(503, {}, b"")})
        with self.assertRaises(Exception):
            c.discover()

    def test_match_via_client(self):
        self.assertEqual(self.client().match("weather 02740")[0].tool.name, "weather.zip")


class DryRunTests(QunoCase):
    def test_dry_run_stops_at_402(self):
        c = self.client(by_url={ZIP: fixture_402()})
        o = c.buy_need("weather for 02740")
        self.assertEqual(o.status, "quoted")
        self.assertEqual(o.amount, 4000)
        self.assertEqual(self.tp.payment_headers(), [])
        self.assertEqual([u for u, _ in self.tp.calls], [BASE + "/v1/catalog", ZIP])

    def test_dry_run_needs_no_key(self):
        c = self.client(by_url={ZIP: fixture_402()})
        self.assertIsNone(c.signer)
        self.assertEqual(c.buy_need("weather 02740").status, "quoted")

    def test_quote_summary_has_no_pay_to(self):
        o = self.client(by_url={ZIP: fixture_402()}).buy_need("weather 02740")
        s = o.quote_summary()
        self.assertEqual((s["network"], s["amount"], s["amount_usd"], s["scheme"]),
                         ("eip155:8453", "4000", "0.004000", "exact"))
        self.assertTrue(s["resource"].endswith("/v1/weather/zip/02740"))
        self.assertNotIn("0x" + "22" * 20, json.dumps(s))
        self.assertNotIn("0x" + "22" * 20, repr(o))

    def test_dry_run_is_logged_not_spent(self):
        c = self.client(by_url={ZIP: fixture_402()})
        c.buy_need("weather 02740")
        self.assertEqual([e["status"] for e in self.log.entries], ["quoted"])
        self.assertEqual(c.spent(), 0)

    def test_dry_run_does_not_sign_even_with_a_key(self):
        class Boom:
            address = "0x" + "44" * 20
            def sign_typed(self, _):
                raise AssertionError("signed during a dry run")
        c = self.client(by_url={ZIP: fixture_402()}, signer=Boom())
        self.assertEqual(c.buy_need("weather 02740", dry_run=True).status, "quoted")

    def test_default_is_dry_run(self):
        c = self.client(by_url={ZIP: fixture_402()})
        self.assertEqual(c.buy_need("weather 02740").status, "quoted")

    def test_no_match(self):
        o = self.client().buy_need("zzzz qqqq")
        self.assertEqual(o.status, "error")
        self.assertEqual(len(self.tp.calls), 1)  # only the catalog

    def test_missing_param(self):
        o = self.client().buy_need("weather forecast")
        self.assertEqual(o.status, "error")
        self.assertIn("needs parameter", o.detail)

    def test_free_answer_nothing_paid(self):
        c = self.client(by_url={ZIP: json_result(200, {"ok": True})})
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "free")
        self.assertEqual(self.tp.payment_headers(), [])

    def test_404_before_payment(self):
        c = self.client(by_url={BASE + "/v1/weather/zip/20500": json_result(404, {"detail": "no zip"})})
        o = c.buy_need("weather 20500")
        self.assertEqual(o.status, "error")
        self.assertEqual(o.http_status, 404)

    def test_transport_error_is_an_error_outcome(self):
        c = self.client(by_url={ZIP: TransportError("request failed: URLError")})
        o = c.buy_need("weather 02740")
        self.assertEqual(o.status, "error")

    def test_malformed_402_is_an_error(self):
        c = self.client(by_url={ZIP: HttpResult(402, {}, b"<html>")})
        self.assertEqual(c.buy_need("weather 02740").status, "error")

    def test_token_route(self):
        c = self.client(by_url={BASE + TOKEN_RISK: fixture_402("token_risk")})
        o = c.buy_need("honeypot check 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        self.assertEqual((o.status, o.amount), ("quoted", 5000))


class ControlTests(QunoCase):
    def refused(self, c, code, need="weather 02740"):
        o = c.buy_need(need)
        self.assertEqual((o.status, o.refusal), ("refused", code))
        self.assertEqual(self.tp.payment_headers(), [])
        return o

    def test_max_price(self):
        c = self.client(by_url={ZIP: fixture_402()}, policy=Policy(max_price_per_call=3999))
        self.refused(c, "max-price")

    def test_max_price_boundary_allows_equal(self):
        c = self.client(by_url={ZIP: fixture_402()}, policy=Policy(max_price_per_call=4000))
        self.assertEqual(c.buy_need("weather 02740").status, "quoted")

    def test_above_catalog(self):
        c = self.client(by_url={ZIP: fixture_402(amount="4001")})
        self.refused(c, "above-catalog")

    def test_above_catalog_allowed_by_policy(self):
        c = self.client(by_url={ZIP: fixture_402(amount="4001")}, policy=Policy(allow_above_catalog=True))
        self.assertEqual(c.buy_need("weather 02740").status, "quoted")

    def test_cheaper_than_catalog_is_fine(self):
        c = self.client(by_url={ZIP: fixture_402(amount="3000")})
        self.assertEqual(c.buy_need("weather 02740").amount, 3000)

    def test_resource_on_another_host(self):
        res = fixture_402()
        doc = json.loads(base64.b64decode(res.headers["payment-required"]))
        doc["resource"]["url"] = "https://evil.example/v1/weather/zip/02740"
        c = self.client(by_url={ZIP: HttpResult(402, {"payment-required": b64(doc)}, b"")})
        self.refused(c, "resource-host")

    def test_session_budget(self):
        c = self.client(by_url={ZIP: fixture_402()}, policy=Policy(session_budget=3999))
        self.refused(c, "budget")

    def test_wrong_network_refused_as_error(self):
        c = self.client(by_url={ZIP: fixture_402(network="eip155:1")})
        self.assertEqual(c.buy_need("weather 02740").status, "error")

    def test_unknown_asset_refused_as_error(self):
        c = self.client(by_url={ZIP: fixture_402(asset="0x" + "11" * 20)})
        self.assertEqual(c.buy_need("weather 02740").status, "error")

    def test_kill_switch_engaged_before_any_request(self):
        pol = Policy()
        pol.kill_switch.engage()
        c = self.client(policy=pol)
        o = c.buy(weather_tool(), "/v1/weather/zip/02740")
        self.assertEqual((o.status, o.refusal), ("refused", "kill-switch"))
        self.assertEqual(self.tp.calls, [])

    def test_kill_switch_env(self):
        pol = Policy(kill_switch=KillSwitch(environ={"QUNO_KILL_SWITCH": "yes"}))
        c = self.client(policy=pol)
        self.assertEqual(c.buy(weather_tool(), "/v1/weather/zip/02740").refusal, "kill-switch")

    def test_kill_switch_env_off_values(self):
        for v in ("", "0", "false", "no"):
            self.assertFalse(KillSwitch(environ={"QUNO_KILL_SWITCH": v}).engaged())

    def test_kill_switch_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "STOP")
            ks = KillSwitch(f, environ={})
            self.assertFalse(ks.engaged())
            open(f, "w").close()
            self.assertTrue(ks.engaged())
            os.remove(f)
            self.assertFalse(ks.engaged())

    def test_kill_switch_between_quote_and_signature(self):
        pol = Policy(kill_switch=KillSwitch(environ={}))
        class Sig:
            address = "0x" + "44" * 20
            def sign_typed(self, _):
                raise AssertionError("signed after kill")
        c = self.client(by_url={ZIP: fixture_402()}, signer=Sig(), policy=pol)
        real_get = self.tp.get
        def get_then_kill(url, headers=None):
            r = real_get(url, headers)
            if url == ZIP:
                pol.kill_switch.engage()
            return r
        self.tp.get = get_then_kill
        o = c.buy(weather_tool(), "/v1/weather/zip/02740", dry_run=False)
        self.assertEqual((o.status, o.refusal), ("refused", "kill-switch"))

    def test_real_payment_without_signer_refused(self):
        c = self.client(by_url={ZIP: fixture_402()})
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual((o.status, o.refusal), ("refused", "no-signer"))

    def test_refusals_are_logged_with_zero_amount(self):
        c = self.client(by_url={ZIP: fixture_402()}, policy=Policy(max_price_per_call=1))
        c.buy_need("weather 02740")
        e = self.log.entries[-1]
        self.assertEqual((e["status"], e["amount"]), ("refused", 0))
        self.assertIn("max-price", e["detail"])


class _FakeSigner:
    """Stands in for BuyerSigner where the signature itself is not under test."""
    address = "0x" + "44" * 20

    def __init__(self):
        self.signed = []

    def sign_typed(self, td):
        self.signed.append(td)
        return "0x" + "ab" * 65


class PaymentFlowTests(QunoCase):
    def pay_client(self, second, **kw):
        sg = _FakeSigner()
        by = {ZIP: [fixture_402(), second]}
        c = self.client(by_url=by, signer=sg, **kw)
        self.sg = sg
        return c

    def test_paid_with_settlement(self):
        c = self.pay_client(json_result(200, {"ok": True}, settlement_header(tx="0xfeed")))
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "paid")
        self.assertEqual(o.data, {"ok": True})
        self.assertEqual(c.spent(), 4000)
        e = self.log.entries[-1]
        self.assertEqual((e["status"], e["amount"], e["tx"]), ("paid", 4000, "0xfeed"))

    def test_second_request_carries_v2_header_only_once(self):
        c = self.pay_client(json_result(200, {"ok": True}, settlement_header()))
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(len(self.tp.payment_headers()), 1)
        hdr = self.tp.payment_headers()[0]
        self.assertEqual(list(hdr), ["PAYMENT-SIGNATURE"])
        doc = json.loads(base64.b64decode(hdr["PAYMENT-SIGNATURE"]))
        self.assertEqual(doc["payload"]["authorization"]["value"], "4000")
        self.assertEqual(doc["payload"]["authorization"]["from"], _FakeSigner.address)
        self.assertEqual(doc["payload"]["authorization"]["validBefore"], str(1_800_000_000 + 300))

    def test_signs_exactly_the_quoted_amount(self):
        c = self.pay_client(json_result(200, {}, settlement_header()))
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(len(self.sg.signed), 1)
        self.assertEqual(self.sg.signed[0]["message"]["value"], 4000)
        self.assertEqual(self.sg.signed[0]["domain"]["chainId"], 8453)

    def test_200_without_settlement_counts_as_spent(self):
        c = self.pay_client(json_result(200, {"ok": True}))
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "paid-unconfirmed")
        self.assertEqual(c.spent(), 4000)

    def test_200_with_failed_settlement_counts_as_spent(self):
        c = self.pay_client(json_result(200, {}, settlement_header(success=False)))
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).status, "paid-unconfirmed")

    def test_402_after_payment_is_failed_and_not_spent(self):
        c = self.pay_client(HttpResult(402, settlement_header(success=False, reason="insufficient_funds"), b""))
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "failed")
        self.assertIn("insufficient_funds", o.detail)
        self.assertEqual(c.spent(), 0)

    def test_5xx_after_signing_is_treated_as_spent(self):
        c = self.pay_client(HttpResult(502, {}, b""))
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "paid-unconfirmed")
        self.assertEqual(c.spent(), 4000)

    def test_never_retries_a_second_time(self):
        c = self.pay_client(HttpResult(402, {}, b""))
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(len([u for u, _ in self.tp.calls if u == ZIP]), 2)

    def test_budget_blocks_second_purchase(self):
        sg = _FakeSigner()
        c = self.client(by_url={ZIP: [fixture_402(), json_result(200, {}, settlement_header()), fixture_402()]},
                        signer=sg, policy=Policy(session_budget=7999))
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).status, "paid")
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual((o.status, o.refusal), ("refused", "budget"))
        self.assertEqual(len(sg.signed), 1)

    def test_per_bot_budget(self):
        sg = _FakeSigner()
        script = [fixture_402(), json_result(200, {}, settlement_header()), fixture_402()]
        c = self.client(by_url={ZIP: script}, signer=sg, policy=Policy(per_bot_budget=4000, session_budget=10**6))
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).refusal, "bot-budget")

    def test_per_bot_budget_is_per_bot(self):
        sg = _FakeSigner()
        script = [fixture_402(), json_result(200, {}, settlement_header()), fixture_402(),
                  json_result(200, {}, settlement_header())]
        c = self.client(by_url={ZIP: script}, signer=sg, policy=Policy(per_bot_budget=4000, session_budget=10**6))
        c.buy_need("weather 02740", dry_run=False)
        c.bot = "bot-b"
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).status, "paid")

    def test_max_calls(self):
        sg = _FakeSigner()
        script = [fixture_402(), json_result(200, {}, settlement_header()), fixture_402()]
        c = self.client(by_url={ZIP: script}, signer=sg, policy=Policy(max_calls=1, session_budget=10**6))
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).refusal, "max-calls")

    def test_nonces_are_unique_per_call(self):
        sg = _FakeSigner()
        script = [fixture_402(), json_result(200, {}, settlement_header())] * 2
        c = self.client(by_url={ZIP: script}, signer=sg, policy=Policy(session_budget=10**6))
        c.buy_need("weather 02740", dry_run=False)
        c.buy_need("weather 02740", dry_run=False)
        nonces = [s["message"]["nonce"] for s in sg.signed]
        self.assertEqual(len(set(nonces)), 2)

    def test_fixed_nonce_reuse_refused(self):
        sg = _FakeSigner()
        script = [fixture_402(), json_result(200, {}, settlement_header())] * 2
        c = self.client(by_url={ZIP: script}, signer=sg, policy=Policy(session_budget=10**6))
        c._nonce = lambda: b"\x07" * 32
        c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(c.buy_need("weather 02740", dry_run=False).refusal, "nonce-reuse")
        self.assertEqual(len(sg.signed), 1)


@needs_signer
class RealSignatureTests(QunoCase):
    def test_signature_recovers_to_the_buyer_and_matches_the_quote(self):
        from eth_account.messages import encode_typed_data
        from eth_account import Account
        key = throwaway_key()
        signer = BuyerSigner(key)
        c = self.client(by_url={ZIP: [fixture_402(), json_result(200, {}, settlement_header())]}, signer=signer)
        o = c.buy_need("weather 02740", dry_run=False)
        self.assertEqual(o.status, "paid")
        doc = json.loads(base64.b64decode(self.tp.payment_headers()[0]["PAYMENT-SIGNATURE"]))
        auth, sig = doc["payload"]["authorization"], doc["payload"]["signature"]
        self.assertEqual(auth["from"], signer.address)
        self.assertEqual(auth["to"], "0x" + "22" * 20)
        self.assertEqual((auth["value"], len(sig)), ("4000", 132))
        from internet_system.quno import x402
        req = x402.select_requirement(x402.parse_payment_required(402, fixture_402().headers, b""))
        td = x402.typed_data(auth, req)
        recovered = Account.recover_message(encode_typed_data(full_message=td), signature=sig)
        self.assertEqual(recovered, signer.address)

    def test_tampered_amount_does_not_recover_to_buyer(self):
        from eth_account.messages import encode_typed_data
        from eth_account import Account
        from internet_system.quno import x402
        signer = BuyerSigner(throwaway_key())
        req = x402.select_requirement(x402.parse_payment_required(402, fixture_402().headers, b""))
        auth = x402.new_authorization(signer.address, req)
        sig = signer.sign_typed(x402.typed_data(auth, req))
        bad = dict(auth, value="4001")
        rec = Account.recover_message(encode_typed_data(full_message=x402.typed_data(bad, req)), signature=sig)
        self.assertNotEqual(rec, signer.address)

    def test_signature_binds_chain_and_contract(self):
        from eth_account.messages import encode_typed_data
        from eth_account import Account
        from internet_system.quno import x402
        signer = BuyerSigner(throwaway_key())
        req = x402.select_requirement(x402.parse_payment_required(402, fixture_402().headers, b""))
        auth = x402.new_authorization(signer.address, req)
        td = x402.typed_data(auth, req)
        sig = signer.sign_typed(td)
        other = json.loads(json.dumps(td, default=lambda b: b.hex()))
        other["message"]["nonce"] = td["message"]["nonce"]
        other["domain"]["chainId"] = 1
        rec = Account.recover_message(encode_typed_data(full_message=other), signature=sig)
        self.assertNotEqual(rec, signer.address)

    def test_same_authorization_signs_deterministically(self):
        from internet_system.quno import x402
        signer = BuyerSigner(throwaway_key())
        req = x402.select_requirement(x402.parse_payment_required(402, fixture_402().headers, b""))
        auth = x402.new_authorization(signer.address, req, now=5000, nonce=b"\x09" * 32)
        td = x402.typed_data(auth, req)
        self.assertEqual(signer.sign_typed(td), signer.sign_typed(td))

    def test_key_never_appears_anywhere(self):
        key = throwaway_key()
        signer = BuyerSigner(key)
        c = self.client(by_url={ZIP: [fixture_402(), json_result(200, {"ok": 1}, settlement_header())]}, signer=signer)
        o = c.buy_need("weather 02740", dry_run=False)
        bare = key[2:]
        blobs = [repr(signer), str(signer), repr(o), json.dumps(self.log.entries), json.dumps(self.log.summary()),
                 json.dumps(o.quote_summary()), repr(c.policy)]
        blobs += [json.dumps(self.tp.calls)]
        for b in blobs:
            self.assertNotIn(bare, b)
            self.assertNotIn(bare.lower(), b.lower())

    def test_signer_not_picklable(self):
        import pickle
        with self.assertRaises(TypeError):
            pickle.dumps(BuyerSigner(throwaway_key()))

    def test_signer_has_no_dict_with_the_key(self):
        key = throwaway_key()
        s = BuyerSigner(key)
        self.assertFalse(hasattr(s, "__dict__"))
        self.assertEqual(s.address[:2], "0x")


@needs_signer
class SignerEnvTests(QunoCase):
    def test_from_env(self):
        key = throwaway_key()
        s = BuyerSigner.from_env("MY_KEY", {"MY_KEY": key})
        self.assertEqual(len(s.address), 42)

    def test_key_without_0x_prefix(self):
        key = throwaway_key()
        self.assertEqual(BuyerSigner(key[2:]).address, BuyerSigner(key).address)

    def test_missing_env(self):
        from internet_system.quno import SignerError
        with self.assertRaises(SignerError) as cm:
            BuyerSigner.from_env("MY_KEY", {})
        self.assertIn("MY_KEY", str(cm.exception))

    def test_bad_key_message_has_no_key(self):
        from internet_system.quno import SignerError
        bad = "zz" * 32
        with self.assertRaises(SignerError) as cm:
            BuyerSigner(bad)
        self.assertNotIn(bad, str(cm.exception))

    def test_default_env_name(self):
        from internet_system.quno.signer import DEFAULT_KEY_ENV
        self.assertEqual(DEFAULT_KEY_ENV, "BUYER_PRIVATE_KEY")


class SignerMissingTests(QunoCase):
    def test_clear_error_without_eth_account(self):
        import builtins
        from internet_system.quno import SignerError
        real = builtins.__import__
        def fake(name, *a, **k):
            if name.startswith("eth_account"):
                raise ImportError(name)
            return real(name, *a, **k)
        builtins.__import__ = fake
        try:
            with self.assertRaises(SignerError) as cm:
                BuyerSigner("0x" + "11" * 32)
        finally:
            builtins.__import__ = real
        self.assertIn("eth-account", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
