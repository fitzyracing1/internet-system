"""Spending controls: per-call cap, budgets, kill switch."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from typing import Mapping, Optional, Tuple

from .x402 import DEFAULT_NETWORKS

KILL_ENV = "QUNO_KILL_SWITCH"


class Refused(Exception):
    """A control stopped the purchase. Nothing was signed or sent."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class KillSwitch:
    """Engaged by .engage(), by env QUNO_KILL_SWITCH=1/true/yes/on, or by the existence of a file."""

    def __init__(self, path: Optional[str] = None, environ: Optional[Mapping[str, str]] = None) -> None:
        self.path = path
        self._env = os.environ if environ is None else environ
        self._event = threading.Event()

    def engage(self) -> None:
        self._event.set()

    def engaged(self) -> bool:
        if self._event.is_set():
            return True
        if str(self._env.get(KILL_ENV, "")).strip().lower() in ("1", "true", "yes", "on"):
            return True
        return bool(self.path and os.path.exists(self.path))

    def check(self) -> None:
        if self.engaged():
            raise Refused("kill-switch", "kill switch is engaged")


@dataclass
class Policy:
    """All amounts are atomic USDC (1 USDC = 1_000_000)."""
    max_price_per_call: int = 10_000          # $0.01
    session_budget: int = 50_000              # $0.05
    per_bot_budget: Optional[int] = None      # optional tighter cap per bot name
    max_calls: Optional[int] = None
    networks: Tuple[str, ...] = DEFAULT_NETWORKS
    allow_above_catalog: bool = False         # pay more than the catalog advertised?
    kill_switch: KillSwitch = field(default_factory=KillSwitch)

    def check_price(self, amount: int, advertised: Optional[int]) -> None:
        if amount > self.max_price_per_call:
            raise Refused("max-price", "quoted %d exceeds per-call max %d" % (amount, self.max_price_per_call))
        if advertised is not None and amount > advertised and not self.allow_above_catalog:
            raise Refused("above-catalog", "quoted %d is above the catalog price %d" % (amount, advertised))

    def check_budget(self, amount: int, spent_total: int, spent_bot: int, calls: int) -> None:
        if spent_total + amount > self.session_budget:
            raise Refused("budget", "would exceed session budget %d (spent %d)" % (self.session_budget, spent_total))
        if self.per_bot_budget is not None and spent_bot + amount > self.per_bot_budget:
            raise Refused("bot-budget", "would exceed per-bot budget %d (spent %d)" % (self.per_bot_budget, spent_bot))
        if self.max_calls is not None and calls + 1 > self.max_calls:
            raise Refused("max-calls", "would exceed max calls %d" % self.max_calls)
