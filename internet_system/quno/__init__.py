"""Quno buyer client (real network, real money when you opt in).

Kept apart from the offline simulator: nothing in the core imports this package.
Install the signing extra with: pip install "internet-system[quno]"
"""
from .catalog import DEFAULT_BASE, Match, Tool, match_need, parse_catalog, parse_catalog_json
from .client import Outcome, QunoClient
from .ledger import ActivityLog
from .policy import KillSwitch, Policy, Refused
from .signer import BuyerSigner, SignerError, signer_available
from .transport import TransportError, UrllibTransport
from .x402 import X402Error

__all__ = ["ActivityLog", "BuyerSigner", "DEFAULT_BASE", "KillSwitch", "Match", "Outcome", "Policy",
           "QunoClient", "Refused", "SignerError", "Tool", "TransportError", "UrllibTransport",
           "X402Error", "match_need", "parse_catalog", "parse_catalog_json", "signer_available"]
