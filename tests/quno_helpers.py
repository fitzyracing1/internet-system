"""Helpers for the Quno client tests: recorded fixtures, a fake transport, a throwaway key."""
import base64
import json
import pathlib
import secrets
import unittest

from internet_system.quno import (ActivityLog, KillSwitch, Policy, QunoClient, parse_catalog,
                                  signer_available)
from internet_system.quno.transport import HttpResult
from internet_system.quno.x402 import USDC_ASSETS
from tests.helpers import SimCase

FIX = pathlib.Path(__file__).resolve().parent / "fixtures"
BASE = "https://quno-production.up.railway.app"
FAKE_PAYTO = "0x" + "22" * 20          # placeholder used in the recorded fixtures (not Quno's)
needs_signer = unittest.skipUnless(signer_available(), "eth-account not installed (pip install '.[quno]')")


def load(name):
    return json.loads((FIX / name).read_text())


def catalog_doc():
    return load("quno_catalog.json")


def tools():
    return parse_catalog(catalog_doc())


def tool(path):
    return next(t for t in tools() if t.path == path)


def b64(doc):
    return base64.b64encode(json.dumps(doc).encode()).decode()


def fixture_402(name="weather_zip", **accept_over):
    rec = load("quno_402.json")[name]
    doc = json.loads(json.dumps(rec["payment_required"]))
    doc["accepts"][0].update(accept_over)
    return HttpResult(402, {"payment-required": b64(doc), "content-type": "application/json"},
                      json.dumps(rec["body"]).encode())


def json_result(status, doc, headers=None):
    return HttpResult(status, dict(headers or {}), json.dumps(doc).encode())


def settlement_header(success=True, tx="0xabc", reason=""):
    d = {"success": success, "transaction": tx, "network": "eip155:8453", "payer": "x"}
    if reason:
        d["errorReason"] = reason
    return {"payment-response": b64(d)}


def throwaway_key():
    """Generated at runtime; never written anywhere."""
    return "0x" + secrets.token_hex(32)


class FakeTransport:
    """Scripted transport: .script is a list of HttpResult (or exceptions) returned in order."""

    def __init__(self, script=None, by_url=None):
        self.script = list(script or [])
        self.by_url = dict(by_url or {})
        self.calls = []          # (url, headers)

    def get(self, url, headers=None):
        self.calls.append((url, dict(headers or {})))
        if url in self.by_url and not (self.script and headers):
            v = self.by_url[url]
            if isinstance(v, list):
                v = v.pop(0)
        elif self.script:
            v = self.script.pop(0)
        else:
            raise AssertionError("unexpected request to %s" % url)
        if isinstance(v, Exception):
            raise v
        return v

    def payment_headers(self):
        return [h for _, h in self.calls if any(k.lower() in ("payment-signature", "x-payment") for k in h)]


class QunoCase(SimCase):
    """Offline-guarded: the fake transport must be the only thing the client talks to."""

    def client(self, script=None, by_url=None, signer=None, policy=None, bot="bot-a", log=None):
        by = {BASE + "/v1/catalog": json_result(200, catalog_doc())}
        by.update(by_url or {})
        self.tp = FakeTransport(script, by)
        self.log = log if log is not None else ActivityLog()
        self.cl = QunoClient(BASE, transport=self.tp, policy=policy or Policy(), log=self.log,
                             signer=signer, bot=bot, now_fn=lambda: 1_800_000_000)
        return self.cl
