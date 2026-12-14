"""HTTP transport for the Quno client. The only module that opens a socket.

* GET only, https only (http allowed solely for localhost)
* redirects are NOT followed, so a payment header can never be sent to another host
* host allow-list, response size cap, timeout
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Optional, Protocol, Sequence
from urllib.parse import urlsplit

USER_AGENT = "internet-system-quno-client/0.2"
MAX_BODY = 1_000_000


class TransportError(Exception):
    pass


@dataclass
class HttpResult:
    status: int
    headers: Dict[str, str]          # lower-case keys
    body: bytes = field(default=b"", repr=False)


class Transport(Protocol):
    def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> HttpResult: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def check_url(url: str, allowed_hosts: Sequence[str]) -> None:
    p = urlsplit(url)
    local = p.hostname in ("localhost", "127.0.0.1", "::1")
    if p.scheme != "https" and not (p.scheme == "http" and local):
        raise TransportError("only https URLs are allowed")
    if not p.hostname or p.hostname not in allowed_hosts:
        raise TransportError("host not on the allow-list: %s" % (p.hostname,))
    if p.username or p.password:
        raise TransportError("credentials in URL are not allowed")


class UrllibTransport:
    def __init__(self, allowed_hosts: Sequence[str], timeout: float = 20.0) -> None:
        self.allowed_hosts = tuple(allowed_hosts)
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> HttpResult:
        check_url(url, self.allowed_hosts)
        h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        h.update(headers or {})
        req = urllib.request.Request(url, headers=h, method="GET")
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                return HttpResult(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(MAX_BODY))
        except urllib.error.HTTPError as e:
            try:
                body = e.read(MAX_BODY)
            finally:
                e.close()
            return HttpResult(e.code, {k.lower(): v for k, v in e.headers.items()}, body)
        except Exception as e:  # noqa: BLE001
            raise TransportError("request failed: %s" % type(e).__name__) from None
