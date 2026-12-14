"""Quno buyer client: discover, match, quote (dry run), and pay.

WARNING: `buy(..., dry_run=False)` moves REAL USDC from the buyer's wallet on Base.
Dry run (the default) stops at the HTTP 402 and signs nothing.

Flow for one purchase:
  1. kill switch check
  2. unpaid GET of the route -> expect 402 (anything else is returned as-is, nothing is paid)
  3. parse the 402; pick an `exact` requirement on an allowed network in known USDC
  4. checks: resource host == requested host, amount <= max price per call, amount <= catalog price,
     budgets (session, per bot, call count)
  5. dry run -> record "quoted" and stop
  6. sign EIP-3009 with the buyer key, retry once with the payment header, record the result
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit

from .catalog import DEFAULT_BASE, Match, Tool, match_need, parse_catalog_json
from .ledger import FAILED, PAID, PAID_UNCONFIRMED, QUOTED, REFUSED, ActivityLog
from .policy import Policy, Refused
from .signer import BuyerSigner
from .transport import HttpResult, Transport, TransportError, UrllibTransport
from .x402 import (Quote, Requirement, X402Error, decode_settlement, new_authorization,
                   parse_payment_required, payment_header, select_requirement, short_addr, typed_data)


@dataclass
class Outcome:
    status: str                       # quoted | paid | paid-unconfirmed | failed | refused | free | error
    url: str
    http_status: Optional[int] = None
    quote: Optional[Quote] = None
    requirement: Optional[Requirement] = None
    refusal: str = ""
    settlement: Optional[Dict[str, Any]] = None
    data: Any = field(default=None, repr=False)
    detail: str = ""

    @property
    def amount(self) -> int:
        return self.requirement.amount if self.requirement else 0

    def quote_summary(self) -> Dict[str, Any]:
        """The quote without secrets (payTo is reported only as present)."""
        r = self.requirement
        if not r:
            return {}
        return {"x402Version": self.quote.version if self.quote else None, "scheme": r.scheme,
                "network": r.network, "asset": r.asset, "amount": str(r.amount),
                "amount_usd": r.amount_usd, "resource": self.quote.resource_url if self.quote else "",
                "maxTimeoutSeconds": r.max_timeout_seconds, "payTo": "present (not shown)"}


class QunoClient:
    def __init__(self, base_url: str = DEFAULT_BASE, transport: Optional[Transport] = None,
                 policy: Optional[Policy] = None, log: Optional[ActivityLog] = None,
                 signer: Optional[BuyerSigner] = None, bot: str = "bot",
                 now_fn=None, nonce_fn=None) -> None:
        self.base = base_url.rstrip("/")
        self.host = urlsplit(self.base).hostname or ""
        self.transport: Transport = transport or UrllibTransport([self.host])
        self.policy = policy or Policy()
        self.log = log if log is not None else ActivityLog()
        self.signer = signer
        self.bot = bot
        self._now = now_fn
        self._nonce = nonce_fn
        self._tools: Optional[List[Tool]] = None
        self._used_nonces: Set[str] = set()

    # ---- discovery -----------------------------------------------------
    def discover(self, refresh: bool = False) -> List[Tool]:
        if self._tools is None or refresh:
            r = self.transport.get(self.base + "/v1/catalog")
            if r.status != 200:
                raise X402Error("catalog answered %d" % r.status)
            self._tools = parse_catalog_json(r.body)
        return self._tools

    def match(self, need: str, params: Optional[Dict[str, str]] = None) -> List[Match]:
        return match_need(need, self.discover(), params)

    # ---- accounting ----------------------------------------------------
    def spent(self, bot: Optional[str] = None) -> int:
        return sum(e["amount"] for e in self.log.entries
                   if e["status"] in (PAID, PAID_UNCONFIRMED) and (bot is None or e["bot"] == bot))

    def _calls(self) -> int:
        return sum(1 for e in self.log.entries if e["status"] in (PAID, PAID_UNCONFIRMED, FAILED))

    def _buyer(self) -> str:
        return short_addr(self.signer.address) if self.signer else ""

    def _rec(self, tool: str, path: str, amount: int, status: str, detail: str = "", tx: str = "") -> None:
        self.log.record(bot=self.bot, buyer=self._buyer(), tool=tool, path=path, amount=amount,
                        status=status, detail=detail, tx=tx)

    # ---- purchase ------------------------------------------------------
    def buy_need(self, need: str, *, params: Optional[Dict[str, str]] = None,
                 dry_run: bool = True) -> Outcome:
        if self.policy.kill_switch.engaged():
            self._rec("", "", 0, REFUSED, "kill-switch: kill switch is engaged")
            return Outcome("refused", "", refusal="kill-switch", detail="kill switch is engaged")
        ms = self.match(need, params)
        if not ms:
            return Outcome("error", "", detail="no Quno tool matches that need")
        top = ms[0]
        if top.missing:
            return Outcome("error", "", detail="best match %s needs parameter(s): %s" %
                           (top.tool.path, ", ".join(top.missing)))
        return self.buy(top.tool, top.url_path or "", dry_run=dry_run)

    def buy(self, tool: Tool, path: str, *, dry_run: bool = True) -> Outcome:
        url = self.base + path
        name = tool.name
        try:
            self.policy.kill_switch.check()
            first = self.transport.get(url)
            if first.status != 402:
                st = "free" if first.status == 200 else "error"
                return Outcome(st, url, first.status, data=_json_or_text(first),
                               detail="seller did not ask for payment (HTTP %d); nothing paid" % first.status)
            quote = parse_payment_required(402, first.headers, first.body)
            req = select_requirement(quote, self.policy.networks)
            self._guard(quote, req, url, tool)
            if dry_run:
                self._rec(name, path, req.amount, QUOTED, "dry run")
                return Outcome("quoted", url, 402, quote, req, detail="dry run: stopped at the 402, nothing signed")
            if self.signer is None:
                raise Refused("no-signer", "no buyer key loaded; refusing a real payment")
            self.policy.kill_switch.check()
            return self._pay(tool, path, url, quote, req)
        except Refused as e:
            self._rec(name, path, 0, REFUSED, "%s: %s" % (e.code, e))
            return Outcome("refused", url, refusal=e.code, detail=str(e))
        except (X402Error, TransportError) as e:
            self._rec(name, path, 0, REFUSED, "error: %s" % e)
            return Outcome("error", url, detail=str(e))

    def _guard(self, quote: Quote, req: Requirement, url: str, tool: Tool) -> None:
        res_host = urlsplit(quote.resource_url).hostname if quote.resource_url else None
        if res_host != self.host:
            raise Refused("resource-host", "402 resource host %r is not the requested host" % (res_host,))
        self.policy.check_price(req.amount, tool.price)
        self.policy.check_budget(req.amount, self.spent(), self.spent(self.bot), self._calls())

    def _pay(self, tool: Tool, path: str, url: str, quote: Quote, req: Requirement) -> Outcome:
        assert self.signer is not None
        auth = new_authorization(self.signer.address, req,
                                 now=self._now() if self._now else None,
                                 nonce=self._nonce() if self._nonce else None)
        if auth["nonce"] in self._used_nonces:
            raise Refused("nonce-reuse", "nonce already used")
        self._used_nonces.add(auth["nonce"])
        sig = self.signer.sign_typed(typed_data(auth, req))
        hname, hvalue = payment_header(quote, req, auth, sig)
        second = self.transport.get(url, {hname: hvalue})
        settle = decode_settlement(second.headers)
        tx = str((settle or {}).get("transaction", ""))
        if second.status == 200:
            ok = bool(settle and settle.get("success"))
            st = PAID if ok else PAID_UNCONFIRMED
            self._rec(tool.name, path, req.amount, st, "" if ok else "no settlement header", tx)
            return Outcome("paid" if ok else "paid-unconfirmed", url, 200, quote, req,
                           settlement=settle, data=_json_or_text(second))
        why = str((settle or {}).get("errorReason", "")) or "HTTP %d" % second.status
        if second.status >= 500:
            # the seller may still settle the signed authorization: count it as spent until proven otherwise
            self._rec(tool.name, path, req.amount, PAID_UNCONFIRMED, "ambiguous after signing: " + why, tx)
            return Outcome("paid-unconfirmed", url, second.status, quote, req, settlement=settle,
                           detail="seller error after payment was signed; treated as spent: " + why)
        self._rec(tool.name, path, 0, FAILED, "payment not accepted: " + why)
        return Outcome("failed", url, second.status, quote, req, settlement=settle,
                       detail="payment not accepted: " + why)


def _json_or_text(r: HttpResult) -> Any:
    try:
        return json.loads(r.body.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return r.body[:2000].decode("utf-8", "replace")
