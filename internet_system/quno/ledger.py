"""Activity log and stats for the buyer: who bought what, spend per bot.

Entries hold route, amount, status and a shortened buyer address. They never
hold a key, a signature or a payment header.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional

from .x402 import atomic_to_usd

PAID = "paid"                      # settled (or 2xx after a signed payment)
PAID_UNCONFIRMED = "paid-unconfirmed"
QUOTED = "quoted"                  # dry run: stopped at the 402
REFUSED = "refused"                # a control stopped it before signing
FAILED = "failed"                  # payment sent but seller did not deliver


class ActivityLog:
    def __init__(self, path: Optional[str] = None, clock=time.time) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.path = path
        self._clock = clock
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            self.entries.append(json.loads(line))
            except FileNotFoundError:
                pass

    def record(self, *, bot: str, buyer: str, tool: str, path: str, amount: int,
               status: str, detail: str = "", tx: str = "") -> Dict[str, Any]:
        e = {"ts": int(self._clock()), "bot": bot, "buyer": buyer, "tool": tool, "path": path,
             "amount": int(amount), "status": status, "detail": detail, "tx": tx}
        self.entries.append(e)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(e, sort_keys=True) + "\n")
        return e

    # ---- stats -------------------------------------------------------
    def _paid(self) -> List[Dict[str, Any]]:
        return [e for e in self.entries if e["status"] in (PAID, PAID_UNCONFIRMED)]

    def spend_per_bot(self) -> Dict[str, int]:
        out: Dict[str, int] = defaultdict(int)
        for e in self._paid():
            out[e["bot"]] += e["amount"]
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))

    def bought_per_bot(self) -> Dict[str, Dict[str, int]]:
        out: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for e in self._paid():
            out[e["bot"]][e["tool"]] += 1
        return {b: dict(sorted(t.items(), key=lambda kv: (-kv[1], kv[0]))) for b, t in sorted(out.items())}

    def most_bought(self, n: int = 5) -> List[Dict[str, Any]]:
        c: Dict[str, int] = defaultdict(int)
        for e in self._paid():
            c[e["tool"]] += 1
        return [{"tool": t, "count": k} for t, k in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]

    def highest_paid(self, n: int = 5) -> List[Dict[str, Any]]:
        m: Dict[str, int] = {}
        for e in self._paid():
            m[e["tool"]] = max(m.get(e["tool"], 0), e["amount"])
        return [{"tool": t, "amount": a, "usd": atomic_to_usd(a)}
                for t, a in sorted(m.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]

    def total_spent(self) -> int:
        return sum(e["amount"] for e in self._paid())

    def summary(self) -> Dict[str, Any]:
        by_status: Dict[str, int] = defaultdict(int)
        for e in self.entries:
            by_status[e["status"]] += 1
        return {
            "events": len(self.entries),
            "by_status": dict(sorted(by_status.items())),
            "total_spent_usd": atomic_to_usd(self.total_spent()),
            "spend_per_bot_usd": {b: atomic_to_usd(a) for b, a in self.spend_per_bot().items()},
            "most_bought": self.most_bought(),
            "highest_paid": self.highest_paid(),
            "who_bought_what": self.bought_per_bot(),
        }
