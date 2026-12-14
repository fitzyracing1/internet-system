"""Buyer signer: EIP-3009 signatures from a key that exists only in an env var.

Requires the optional extra: `pip install internet-system[quno]` (eth-account).
The key is read once from the environment variable the buyer sets at runtime.
It is never written to disk, logged, printed, put in an exception message or
shown by repr().
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Mapping, Optional

from .x402 import X402Error, short_addr

DEFAULT_KEY_ENV = "BUYER_PRIVATE_KEY"
_KEY = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")


class SignerError(Exception):
    """Signer unavailable or key missing/invalid. Messages never contain the key."""


class BuyerSigner:
    __slots__ = ("_acct", "_account_cls", "address")

    def __init__(self, key: str) -> None:
        try:
            from eth_account import Account  # optional extra
        except ImportError:
            raise SignerError("eth-account is not installed (pip install 'internet-system[quno]')") from None
        if not isinstance(key, str) or not _KEY.match(key.strip()):
            raise SignerError("buyer key is not a 32-byte hex string")
        k = key.strip()
        try:
            self._acct = Account.from_key(k if k.startswith("0x") else "0x" + k)
        except Exception:  # noqa: BLE001
            raise SignerError("buyer key rejected") from None
        self._account_cls = Account
        self.address: str = self._acct.address

    @classmethod
    def from_env(cls, var: str = DEFAULT_KEY_ENV,
                 environ: Optional[Mapping[str, str]] = None) -> "BuyerSigner":
        env = os.environ if environ is None else environ
        value = env.get(var)
        if not value:
            raise SignerError("environment variable %s is not set" % var)
        return cls(value)

    def sign_typed(self, full_message: Dict[str, Any]) -> str:
        from eth_account.messages import encode_typed_data
        try:
            signed = self._acct.sign_message(encode_typed_data(full_message=full_message))
        except Exception as e:  # noqa: BLE001
            raise X402Error("signing failed: %s" % type(e).__name__) from None
        sig = bytes(signed.signature).hex()
        return "0x" + sig

    def __repr__(self) -> str:
        return "<BuyerSigner %s>" % short_addr(self.address)

    __str__ = __repr__

    def __reduce__(self):  # no pickling of key material
        raise TypeError("BuyerSigner cannot be pickled")


def signer_available() -> bool:
    try:
        import eth_account  # noqa: F401
        return True
    except ImportError:
        return False
