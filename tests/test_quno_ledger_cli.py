import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from internet_system import cli as core_cli
from internet_system.quno import ActivityLog
from internet_system.quno import cli as quno_cli
from internet_system.quno.ledger import PAID, PAID_UNCONFIRMED, QUOTED, REFUSED
from tests.quno_helpers import (BASE, FakeTransport, fixture_402, json_result, catalog_doc,
                                needs_signer, settlement_header, throwaway_key)
from tests.helpers import SimCase

ZIP = BASE + "/v1/weather/zip/02740"


def rec(log, bot, tool, amount, status=PAID):
    return log.record(bot=bot, buyer="0x1234...abcd", tool=tool, path="/p", amount=amount, status=status)


class LedgerTests(SimCase):
    def setUp(self):
        super().setUp()
        self.log = ActivityLog(clock=lambda: 1234)
        rec(self.log, "alice", "weather.zip", 4000)
        rec(self.log, "alice", "weather.zip", 4000)
        rec(self.log, "alice", "nasa.donki", 5000)
        rec(self.log, "bob", "snapshot.latest", 10000)
        rec(self.log, "bob", "weather.zip", 4000, PAID_UNCONFIRMED)
        rec(self.log, "bob", "weather.zip", 4000, QUOTED)
        rec(self.log, "bob", "weather.zip", 0, REFUSED)

    def test_spend_per_bot(self):
        self.assertEqual(self.log.spend_per_bot(), {"bob": 14000, "alice": 13000})

    def test_most_bought(self):
        self.assertEqual(self.log.most_bought()[0], {"tool": "weather.zip", "count": 3})
        self.assertEqual(len(self.log.most_bought(2)), 2)

    def test_highest_paid(self):
        hp = self.log.highest_paid()
        self.assertEqual(hp[0], {"tool": "snapshot.latest", "amount": 10000, "usd": "0.010000"})
        self.assertEqual(hp[-1]["tool"], "weather.zip")

    def test_who_bought_what(self):
        self.assertEqual(self.log.bought_per_bot()["alice"], {"weather.zip": 2, "nasa.donki": 1})

    def test_quotes_and_refusals_are_not_spend(self):
        self.assertEqual(self.log.total_spent(), 27000)

    def test_summary(self):
        s = self.log.summary()
        self.assertEqual(s["events"], 7)
        self.assertEqual(s["total_spent_usd"], "0.027000")
        self.assertEqual(s["by_status"]["quoted"], 1)
        self.assertEqual(s["spend_per_bot_usd"]["alice"], "0.013000")

    def test_empty(self):
        s = ActivityLog().summary()
        self.assertEqual((s["events"], s["total_spent_usd"], s["most_bought"]), (0, "0.000000", []))

    def test_persistence_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            a = ActivityLog(p, clock=lambda: 1)
            rec(a, "alice", "weather.zip", 4000) if False else a.record(bot="alice", buyer="b", tool="t", path="/", amount=7, status=PAID)
            b = ActivityLog(p)
            self.assertEqual(b.entries, a.entries)
            self.assertEqual(b.total_spent(), 7)

    def test_entry_has_no_secret_fields(self):
        self.assertEqual(sorted(self.log.entries[0]), ["amount", "bot", "buyer", "detail", "path", "status", "tool", "ts", "tx"])


def run_cli(argv, transport=None, environ=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = quno_cli.main(argv, transport=transport, environ=environ if environ is not None else {})
    return code, out.getvalue(), err.getvalue()


def tp(**by):
    d = {BASE + "/v1/catalog": json_result(200, catalog_doc())}
    d.update(by)
    return FakeTransport(by_url=d)


class CliTests(SimCase):
    def test_discover(self):
        code, out, _ = run_cli(["discover"], tp())
        self.assertEqual(code, 0)
        self.assertIn("weather.zip", out)
        self.assertIn("$0.004000", out)

    def test_discover_json(self):
        code, out, _ = run_cli(["--json", "discover"], tp())
        self.assertEqual(code, 0)
        self.assertIn("/v1/nasa/donki", [t["path"] for t in json.loads(out)])

    def test_match(self):
        code, out, _ = run_cli(["match", "weather in Boston"], tp())
        self.assertEqual(code, 0)
        self.assertIn("/v1/weather/zip/{zip}", out)

    def test_match_nothing(self):
        code, out, _ = run_cli(["match", "zzzz"], tp())
        self.assertEqual((code, out.strip()), (1, "no match"))

    def test_quote_shows_the_402(self):
        code, out, _ = run_cli(["quote", "weather 02740"], tp(**{ZIP: fixture_402()}))
        self.assertEqual(code, 0)
        for s in ("status: quoted", "amount: 4000", "network: eip155:8453", "scheme: exact",
                  "asset: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "/v1/weather/zip/02740", "payTo: present (not shown)"):
            self.assertIn(s, out)
        self.assertNotIn("0x" + "22" * 20, out)

    def test_quote_json(self):
        code, out, _ = run_cli(["--json", "quote", "weather 02740"], tp(**{ZIP: fixture_402()}))
        d = json.loads(out)
        self.assertEqual((d["status"], d["quote"]["amount_usd"]), ("quoted", "0.004000"))

    def test_buy_without_pay_is_a_dry_run(self):
        t = tp(**{ZIP: fixture_402()})
        code, out, _ = run_cli(["buy", "weather 02740"], t)
        self.assertEqual(code, 0)
        self.assertIn("status: quoted", out)
        self.assertEqual(t.payment_headers(), [])

    def test_pay_needs_the_confirm_flag(self):
        t = tp(**{ZIP: fixture_402()})
        code, _, err = run_cli(["buy", "weather 02740", "--pay"], t, {"BUYER_PRIVATE_KEY": "x"})
        self.assertEqual(code, 2)
        self.assertIn("--i-understand-this-spends-real-usdc", err)
        self.assertEqual(t.calls, [])

    def test_pay_needs_a_key(self):
        t = tp(**{ZIP: fixture_402()})
        code, _, err = run_cli(["buy", "weather 02740", "--pay", quno_cli.CONFIRM_FLAG], t, {})
        self.assertEqual(code, 2)
        self.assertEqual(t.calls, [])

    def test_max_price_flag(self):
        code, out, _ = run_cli(["quote", "weather 02740", "--max-price", "0.001"], tp(**{ZIP: fixture_402()}))
        self.assertEqual(code, 1)
        self.assertIn("max-price", out + "") if False else self.assertIn("status: refused", out)

    def test_bad_price_flag(self):
        code, _, err = run_cli(["quote", "weather 02740", "--max-price", "abc"], tp())
        self.assertEqual(code, 2)

    def test_kill_file_flag(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "STOP")
            open(f, "w").close()
            t = tp(**{ZIP: fixture_402()})
            code, out, _ = run_cli(["quote", "weather 02740", "--kill-file", f], t)
            self.assertEqual(code, 1)
            self.assertIn("kill switch", out)
            self.assertEqual(t.calls, [])

    def test_kill_env(self):
        t = tp(**{ZIP: fixture_402()})
        code, out, _ = run_cli(["quote", "weather 02740"], t, {"QUNO_KILL_SWITCH": "1"})
        self.assertEqual(code, 1)

    def test_log_and_stats(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "log.jsonl")
            run_cli(["quote", "weather 02740", "--bot", "alice", "--log", p], tp(**{ZIP: fixture_402()}))
            code, out, _ = run_cli(["stats", "--log", p], None)
            self.assertEqual(code, 0)
            s = json.loads(out)
            self.assertEqual(s["by_status"], {"quoted": 1})
            self.assertEqual(s["total_spent_usd"], "0.000000")

    def test_param_flag(self):
        code, out, _ = run_cli(["quote", "weather", "--param", "zip=02740"], tp(**{ZIP: fixture_402()}))
        self.assertEqual(code, 0)

    def test_core_cli_dispatches_quno_outside_the_guard_import_only(self):
        # the core entry point forwards "quno ..." to this CLI; stats needs no network
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.jsonl")
            open(p, "w").close()
            out = io.StringIO()
            with redirect_stdout(out):
                code = core_cli.main(["quno", "stats", "--log", p])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["events"], 0)


@needs_signer
class CliPayTests(SimCase):
    def test_paid_via_cli_never_prints_the_key(self):
        key = throwaway_key()
        t = tp(**{ZIP: [fixture_402(), json_result(200, {"ok": True}, settlement_header(tx="0xfeed"))]})
        code, out, err = run_cli(["buy", "weather 02740", "--pay", quno_cli.CONFIRM_FLAG, "--bot", "alice"], t,
                                 {"BUYER_PRIVATE_KEY": key})
        self.assertEqual(code, 0)
        self.assertIn("status: paid", out)
        self.assertEqual(len(t.payment_headers()), 1)
        for blob in (out, err, json.dumps(t.calls)):
            self.assertNotIn(key[2:], blob)

    def test_custom_key_env_name(self):
        key = throwaway_key()
        t = tp(**{ZIP: [fixture_402(), json_result(200, {}, settlement_header())]})
        code, out, _ = run_cli(["buy", "weather 02740", "--pay", quno_cli.CONFIRM_FLAG, "--key-env", "OTHER"], t,
                               {"OTHER": key})
        self.assertEqual(code, 0)

    def test_bad_key_exits_2_without_echo(self):
        bad = "not-a-key-" + "q" * 20
        t = tp(**{ZIP: fixture_402()})
        code, out, err = run_cli(["buy", "weather 02740", "--pay", quno_cli.CONFIRM_FLAG], t, {"BUYER_PRIVATE_KEY": bad})
        self.assertEqual(code, 2)
        self.assertNotIn(bad, out + err)
        self.assertEqual(t.calls, [])

    def test_kill_file_stops_a_paid_run_before_any_request(self):
        key = throwaway_key()
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "STOP")
            open(f, "w").close()
            t = tp(**{ZIP: fixture_402()})
            code, out, _ = run_cli(["buy", "weather 02740", "--pay", quno_cli.CONFIRM_FLAG, "--kill-file", f], t,
                                   {"BUYER_PRIVATE_KEY": key})
            self.assertEqual(code, 1)
            self.assertEqual(t.payment_headers(), [])
            self.assertEqual(t.calls, [])


if __name__ == "__main__":
    unittest.main()
