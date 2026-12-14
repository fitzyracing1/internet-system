"""CLI: `python -m internet_system quno ...` (also `python -m internet_system.quno`).

discover   list Quno's paid tools and prices (free, read-only)
match      rank tools for a need (free, read-only)
quote      dry run: request the paid route unpaid and show the 402 quote
buy        like quote; with --pay AND --i-understand-this-spends-real-usdc it pays REAL USDC
stats      activity and spend stats from a log file

The buyer key is read only from the environment (BUYER_PRIVATE_KEY by default) and is never printed.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from .catalog import DEFAULT_BASE
from .client import Outcome, QunoClient
from .ledger import ActivityLog
from .policy import KillSwitch, Policy
from .signer import DEFAULT_KEY_ENV, BuyerSigner, SignerError
from .transport import Transport
from .x402 import X402Error, atomic_to_usd, usd_to_atomic

CONFIRM_FLAG = "--i-understand-this-spends-real-usdc"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="internet-system quno",
                                description="Quno buyer client. 'buy --pay' moves REAL USDC on Base from the buyer's wallet.")
    p.add_argument("--base", default=DEFAULT_BASE, help="Quno base URL")
    p.add_argument("--json", action="store_true", help="machine readable output")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("discover", help="list paid tools and prices")
    m = sub.add_parser("match", help="rank tools for a need")
    m.add_argument("need")
    for name in ("quote", "buy"):
        q = sub.add_parser(name, help="dry-run quote" if name == "quote" else "dry run by default; --pay spends real USDC")
        q.add_argument("need")
        q.add_argument("--param", action="append", default=[], metavar="K=V", help="e.g. zip=02740")
        q.add_argument("--bot", default="bot", help="bot name for the activity log")
        q.add_argument("--max-price", default="0.01", help="max USD per call (default 0.01)")
        q.add_argument("--budget", default="0.05", help="session budget in USD (default 0.05)")
        q.add_argument("--log", default=None, help="JSONL activity log path")
        q.add_argument("--kill-file", default=None, help="if this file exists, all purchases stop")
        q.add_argument("--key-env", default=DEFAULT_KEY_ENV, help="env var holding the buyer key")
        if name == "buy":
            q.add_argument("--pay", action="store_true", help="really pay (needs %s too)" % CONFIRM_FLAG)
            q.add_argument(CONFIRM_FLAG, dest="confirm", action="store_true")
    s = sub.add_parser("stats", help="activity stats from a log")
    s.add_argument("--log", required=True)
    return p


def _out(args: argparse.Namespace, human: str, data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True) if args.json else human)


def _render(o: Outcome) -> str:
    lines = ["status: %s" % o.status, "url: %s" % o.url]
    if o.http_status is not None:
        lines.append("http: %s" % o.http_status)
    for k, v in o.quote_summary().items():
        lines.append("%s: %s" % (k, v))
    if o.detail:
        lines.append(o.detail)
    if o.settlement:
        lines.append("settlement: success=%s network=%s" % (o.settlement.get("success"), o.settlement.get("network")))
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None, transport: Optional[Transport] = None,
         environ: Optional[Dict[str, str]] = None, stdout=None) -> int:
    args = _parser().parse_args(argv)
    if stdout is not None:
        sys.stdout = stdout
    if args.cmd == "stats":
        log = ActivityLog(args.log)
        _out(args, json.dumps(log.summary(), indent=2, sort_keys=True), log.summary())
        return 0
    try:
        policy = Policy(max_price_per_call=usd_to_atomic(getattr(args, "max_price", "0.01")),
                        session_budget=usd_to_atomic(getattr(args, "budget", "0.05")),
                        kill_switch=KillSwitch(getattr(args, "kill_file", None), environ))
    except X402Error as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    pay = args.cmd == "buy" and args.pay
    if pay and not args.confirm:
        print("refusing: --pay spends real USDC; add %s to confirm" % CONFIRM_FLAG, file=sys.stderr)
        return 2
    signer = None
    if pay:
        try:
            signer = BuyerSigner.from_env(args.key_env, environ)
        except SignerError as e:
            print("error: %s" % e, file=sys.stderr)
            return 2
    client = QunoClient(args.base, transport=transport, policy=policy,
                        log=ActivityLog(getattr(args, "log", None)), signer=signer,
                        bot=getattr(args, "bot", "bot"))
    try:
        if args.cmd == "discover":
            tools = client.discover()
            human = "\n".join("%-8s $%s  %s  %s" % (t.name, t.price_usd, t.path, t.description[:60]) for t in tools)
            _out(args, human, [{"name": t.name, "path": t.path, "price_usd": t.price_usd} for t in tools])
            return 0
        if args.cmd == "match":
            ms = client.match(args.need)
            human = "\n".join("%5.1f  $%s  %s%s" % (m.score, m.tool.price_usd, m.tool.path,
                              ("  (needs: %s)" % ", ".join(m.missing)) if m.missing else "") for m in ms[:5]) or "no match"
            _out(args, human, [{"path": m.tool.path, "score": m.score, "missing": list(m.missing)} for m in ms[:5]])
            return 0 if ms else 1
        params = dict(kv.split("=", 1) for kv in args.param if "=" in kv)
        o = client.buy_need(args.need, params=params, dry_run=not pay)
        _out(args, _render(o), {"status": o.status, "url": o.url, "quote": o.quote_summary(), "detail": o.detail})
        return 0 if o.status in ("quoted", "paid", "free") else 1
    except (X402Error, Exception) as e:  # noqa: BLE001
        print("error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
