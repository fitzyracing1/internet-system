"""x402 protocol pieces for the Quno buyer client (pure stdlib, no network).

Implements the buyer side of the x402 "exact" scheme on EVM chains:

* parse an HTTP 402 answer (v2: base64 JSON in the `PAYMENT-REQUIRED` header;
  v1: JSON body with `accepts`)
* choose a payment requirement we are willing to pay (known USDC only)
* build the EIP-3009 `TransferWithAuthorization` typed data to be signed
* encode the payment header (v2 `PAYMENT-SIGNATURE`, v1 `X-PAYMENT`)
* decode the settlement header

Nothing here signs, reads a key, or touches a socket.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

USDC_DECIMALS = 6

# Known USDC contracts. The client refuses to sign for any other asset
# unless the caller adds it explicitly.
USDC_ASSETS: Dict[str, str] = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",   # Base mainnet
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia
}
NETWORK_ALIASES = {"base": "eip155:8453", "base-sepolia": "eip155:84532"}
DEFAULT_NETWORKS = ("eip155:8453",)

_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


class X402Error(Exception):
    """The 402 answer or a payment step was malformed or refused."""


def normalize_network(net: str) -> str:
    return NETWORK_ALIASES.get(net, net)


def chain_id(network: str) -> int:
    net = normalize_network(network)
    if not net.startswith("eip155:"):
        raise X402Error("unsupported network: %r" % (network,))
    try:
        return int(net.split(":", 1)[1])
    except ValueError:
        raise X402Error("bad network id: %r" % (network,)) from None


def usd_to_atomic(price: str) -> int:
    """'$0.004' -> 4000 (USDC has 6 decimals). Must be exactly representable."""
    s = price.strip().lstrip("$")
    try:
        d = Decimal(s)
    except InvalidOperation:
        raise X402Error("bad price: %r" % (price,)) from None
    atomic = d * (10 ** USDC_DECIMALS)
    if d < 0 or atomic != atomic.to_integral_value():
        raise X402Error("price not representable in USDC: %r" % (price,))
    return int(atomic)


def atomic_to_usd(atomic: int) -> str:
    """4000 -> '0.004000' (always six decimals, no float)."""
    q = Decimal(atomic) / (10 ** USDC_DECIMALS)
    return "{:.6f}".format(q)


def short_addr(a: str) -> str:
    return a[:6] + "..." + a[-4:] if len(a) > 12 else a


@dataclass(frozen=True)
class Requirement:
    """One entry of `accepts`. pay_to is hidden from repr/str on purpose."""
    scheme: str
    network: str
    asset: str
    amount: int
    pay_to: str = field(repr=False)
    max_timeout_seconds: int = 300
    extra: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def amount_usd(self) -> str:
        return atomic_to_usd(self.amount)


@dataclass(frozen=True)
class Quote:
    """A parsed 402: protocol version, resource and every offered requirement."""
    version: int
    resource: Dict[str, Any]
    accepts: Tuple[Requirement, ...]
    error: str = ""

    @property
    def resource_url(self) -> str:
        return str(self.resource.get("url", ""))


def _requirement(a: Dict[str, Any], version: int) -> Requirement:
    if not isinstance(a, dict):
        raise X402Error("accepts entry is not an object")
    amt = a.get("amount", a.get("maxAmountRequired"))
    if isinstance(amt, bool) or amt is None or not re.fullmatch(r"[0-9]+", str(amt)):
        raise X402Error("amount missing or not an atomic integer string")
    pay_to, asset = a.get("payTo"), a.get("asset")
    if not isinstance(pay_to, str) or not _ADDR.match(pay_to):
        raise X402Error("payTo missing or not an address")
    if not isinstance(asset, str) or not _ADDR.match(asset):
        raise X402Error("asset missing or not an address")
    extra = a.get("extra") or {}
    if not isinstance(extra, dict):
        raise X402Error("extra is not an object")
    return Requirement(
        scheme=str(a.get("scheme", "")),
        network=normalize_network(str(a.get("network", ""))),
        asset=asset,
        amount=int(str(amt)),
        pay_to=pay_to,
        max_timeout_seconds=int(a.get("maxTimeoutSeconds", 300) or 300),
        extra=extra,
        raw=dict(a),
    )


def parse_payment_required(status: int, headers: Dict[str, str], body: bytes) -> Quote:
    """Parse a 402. `headers` keys must be lower-case."""
    if status != 402:
        raise X402Error("not a 402 (status %d)" % status)
    doc: Optional[Dict[str, Any]] = None
    hv = headers.get("payment-required")
    if hv:
        try:
            doc = json.loads(base64.b64decode(hv, validate=True))
        except Exception:  # noqa: BLE001
            raise X402Error("PAYMENT-REQUIRED header is not base64 JSON") from None
    else:
        try:
            doc = json.loads(body.decode("utf-8"))
        except Exception:  # noqa: BLE001
            raise X402Error("402 carries no PAYMENT-REQUIRED header and no JSON body") from None
    if not isinstance(doc, dict):
        raise X402Error("402 document is not an object")
    version = doc.get("x402Version")
    if version not in (1, 2):
        raise X402Error("unsupported x402Version: %r" % (version,))
    raw_accepts = doc.get("accepts")
    if not isinstance(raw_accepts, list) or not raw_accepts:
        raise X402Error("402 has no accepts")
    resource = doc.get("resource") if isinstance(doc.get("resource"), dict) else {}
    if version == 1:
        # v1 puts resource fields in each accepts entry
        first = raw_accepts[0] if isinstance(raw_accepts[0], dict) else {}
        resource = {"url": first.get("resource", ""), "description": first.get("description", ""),
                    "mimeType": first.get("mimeType", "")}
    return Quote(version=version, resource=resource,
                 accepts=tuple(_requirement(a, version) for a in raw_accepts),
                 error=str(doc.get("error", "")))


def select_requirement(quote: Quote, networks: Sequence[str] = DEFAULT_NETWORKS,
                       extra_assets: Sequence[str] = ()) -> Requirement:
    """First `exact` requirement on an allowed network paying in known USDC."""
    nets = [normalize_network(n) for n in networks]
    extra = {a.lower() for a in extra_assets}
    for r in quote.accepts:
        if r.scheme != "exact" or r.network not in nets:
            continue
        known = USDC_ASSETS.get(r.network, "").lower()
        if r.asset.lower() == known or r.asset.lower() in extra:
            return r
    raise X402Error("no acceptable requirement (need scheme=exact, network in %s, known USDC)" % (nets,))


def new_authorization(buyer: str, req: Requirement, *, now: Optional[int] = None,
                      nonce: Optional[bytes] = None) -> Dict[str, str]:
    """EIP-3009 authorization fields, all strings as the x402 spec carries them."""
    if not _ADDR.match(buyer):
        raise X402Error("buyer is not an address")
    t = int(time.time()) if now is None else now
    n = secrets.token_bytes(32) if nonce is None else nonce
    if len(n) != 32:
        raise X402Error("nonce must be 32 bytes")
    return {
        "from": buyer,
        "to": req.pay_to,
        "value": str(req.amount),
        "validAfter": str(max(0, t - 600)),
        "validBefore": str(t + req.max_timeout_seconds),
        "nonce": "0x" + n.hex(),
    }


def typed_data(auth: Dict[str, str], req: Requirement) -> Dict[str, Any]:
    """Full EIP-712 message for `transferWithAuthorization` on the asset contract.

    The domain comes from the seller's `extra.name` / `extra.version` (USDC: 'USD Coin' / '2').
    """
    name, version = req.extra.get("name"), req.extra.get("version")
    if not name or not version:
        raise X402Error("requirement lacks extra.name / extra.version for the EIP-712 domain")
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TransferWithAuthorization": [
                {"name": "from", "type": "address"},
                {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"},
                {"name": "nonce", "type": "bytes32"},
            ],
        },
        "primaryType": "TransferWithAuthorization",
        "domain": {"name": str(name), "version": str(version), "chainId": chain_id(req.network),
                   "verifyingContract": req.asset},
        "message": {
            "from": auth["from"], "to": auth["to"],
            "value": int(auth["value"]), "validAfter": int(auth["validAfter"]),
            "validBefore": int(auth["validBefore"]), "nonce": bytes.fromhex(auth["nonce"][2:]),
        },
    }


def payment_header(quote: Quote, req: Requirement, auth: Dict[str, str],
                   signature: str) -> Tuple[str, str]:
    """Return (header name, header value) carrying the signed authorization."""
    inner = {"signature": signature, "authorization": auth}
    if quote.version == 2:
        doc: Dict[str, Any] = {"x402Version": 2, "resource": quote.resource,
                               "accepted": req.raw, "payload": inner}
        name = "PAYMENT-SIGNATURE"
    else:
        doc = {"x402Version": 1, "scheme": req.scheme, "network": req.raw.get("network", req.network),
               "payload": inner}
        name = "X-PAYMENT"
    value = base64.b64encode(json.dumps(doc, separators=(",", ":")).encode()).decode()
    return name, value


def decode_settlement(headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """Decode `PAYMENT-RESPONSE` (v2) or `X-PAYMENT-RESPONSE` (v1); None if absent/bad."""
    hv = headers.get("payment-response") or headers.get("x-payment-response")
    if not hv:
        return None
    try:
        doc = json.loads(base64.b64decode(hv, validate=True))
    except Exception:  # noqa: BLE001
        return None
    return doc if isinstance(doc, dict) else None
