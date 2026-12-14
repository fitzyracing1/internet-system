"""HTTP/1.1 on top of the simulated TCP: message parser, server, router, and client (DNS + connect + redirects).

Only plain http:// exists here.  There is no TLS in this simulation; an https:// URL is refused instead of silently
downgraded.
"""
from __future__ import annotations

import calendar
import json
import re
from dataclasses import dataclass, field
from email.utils import formatdate
from http import HTTPStatus
from typing import Any, Callable, Iterable, Optional
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from .net import Host, NetError
from .sim import Future, is_generator, spawn
from .tcp import TcpConn

EPOCH = calendar.timegm((2026, 12, 14, 12, 0, 0))  # virtual time 0 is 2026-12-14 12:00:00 UTC
TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class HttpParseError(NetError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class HttpClientError(NetError):
    pass


class HttpTimeout(HttpClientError):
    pass


def reason(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Unknown"


class Headers:
    """Case-insensitive, order-preserving, repeatable header fields."""

    def __init__(self, items: Optional[Iterable[tuple[str, str]]] = None):
        self._items: list[tuple[str, str]] = []
        for k, v in (items or []):
            self.add(k, v)

    def add(self, name: str, value: str) -> None:
        self._items.append((name, str(value)))

    def set(self, name: str, value: str) -> None:
        self.remove(name)
        self.add(name, value)

    def remove(self, name: str) -> None:
        low = name.lower()
        self._items = [(k, v) for k, v in self._items if k.lower() != low]

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        vals = self.get_all(name)
        return ", ".join(vals) if vals else default

    def get_all(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self._items if k.lower() == low]

    def items(self) -> list[tuple[str, str]]:
        return list(self._items)

    def copy(self) -> "Headers":
        return Headers(self._items)

    def __contains__(self, name: str) -> bool:
        return bool(self.get_all(name))

    def __len__(self) -> int:
        return len(self._items)


@dataclass
class Request:
    method: str
    target: str
    headers: Headers = field(default_factory=Headers)
    body: bytes = b""
    version: str = "HTTP/1.1"
    peer: tuple = ("", 0)  # filled in by the server: the TCP peer as this host sees it

    @property
    def path(self) -> str:
        return unquote(urlsplit(self.target).path or "/")

    @property
    def query(self) -> dict[str, str]:
        return {k: v[-1] for k, v in parse_qs(urlsplit(self.target).query, keep_blank_values=True).items()}

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def to_bytes(self) -> bytes:
        h = self.headers.copy()
        if "content-length" not in h and "transfer-encoding" not in h and (self.body or self.method in ("POST", "PUT", "PATCH")):
            h.set("Content-Length", str(len(self.body)))
        head = f"{self.method} {self.target} {self.version}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        return head.encode("latin-1") + self.body


@dataclass
class Response:
    status: int = 200
    headers: Headers = field(default_factory=Headers)
    body: bytes = b""
    reason_phrase: str = ""
    version: str = "HTTP/1.1"
    url: str = ""
    history: list = field(default_factory=list)
    elapsed_ms: int = 0

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def to_bytes(self, head_only: bool = False) -> bytes:
        h = self.headers.copy()
        if "content-length" not in h and "transfer-encoding" not in h and self.status not in (204, 304) and self.status >= 200:
            h.set("Content-Length", str(len(self.body)))
        phrase = self.reason_phrase or reason(self.status)
        head = f"{self.version} {self.status} {phrase}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        return head.encode("latin-1") + (b"" if head_only else self.body)


def text_response(body: str, status: int = 200, content_type: str = "text/plain; charset=utf-8", **headers: str) -> Response:
    r = Response(status, Headers([("Content-Type", content_type)]), body.encode("utf-8"))
    for k, v in headers.items():
        r.headers.set(k.replace("_", "-"), v)
    return r


def json_response(obj: Any, status: int = 200) -> Response:
    return Response(status, Headers([("Content-Type", "application/json")]),
                    json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def chunked(body: bytes, size: int = 16) -> bytes:
    """Encode a body with Transfer-Encoding: chunked (used by tests and the demo)."""
    out = b""
    for i in range(0, len(body), size):
        piece = body[i:i + size]
        out += f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
    return out + b"0\r\n\r\n"


class Parser:
    """Incremental HTTP/1.x message parser for a byte stream (requests or responses, pipelined)."""

    MAX_FIELDS = 100

    def __init__(self, kind: str, max_header: int = 16 * 1024, max_body: int = 1 << 20, head_only: bool = False):
        assert kind in ("request", "response")
        self.kind, self.max_header, self.max_body, self.head_only = kind, max_header, max_body, head_only
        self.buf = bytearray()
        self.state = "head"
        self.msg: Any = None
        self.remaining = 0
        self.body = bytearray()

    def feed(self, data: bytes) -> list:
        self.buf += data
        out = []
        while True:
            m = self._step()
            if m is None:
                break
            out.append(m)
        return out

    def eof(self):
        """The peer closed.  Completes a read-until-close response; any other partial message is an error."""
        if self.state == "body_close":
            m = self._finish()
            return m
        if self.state != "head" or self.buf:
            raise HttpParseError(400, "connection closed in the middle of a message")
        return None

    def _finish(self):
        msg = self.msg
        msg.body = bytes(self.body)
        self.msg, self.body, self.state = None, bytearray(), "head"
        return msg

    def _step(self):
        if self.state == "head":
            end = self.buf.find(b"\r\n\r\n")
            if end < 0:
                if len(self.buf) > self.max_header:
                    raise HttpParseError(431, "header section too large")
                return None
            if end > self.max_header:
                raise HttpParseError(431, "header section too large")
            head = bytes(self.buf[:end])
            del self.buf[: end + 4]
            self.msg = self._parse_head(head)
            return self._after_head()
        if self.state == "body_len":
            take = min(self.remaining, len(self.buf))
            self.body += self.buf[:take]
            del self.buf[:take]
            self.remaining -= take
            return self._finish() if self.remaining == 0 else None
        if self.state == "body_close":
            self.body += self.buf
            self.buf.clear()
            if len(self.body) > self.max_body:
                raise HttpParseError(413, "body too large")
            return None
        if self.state == "chunk_size":
            i = self.buf.find(b"\r\n")
            if i < 0:
                if len(self.buf) > 1024:
                    raise HttpParseError(400, "chunk size line too long")
                return None
            line = bytes(self.buf[:i]).split(b";", 1)[0].strip()
            del self.buf[: i + 2]
            try:
                n = int(line, 16)
                if n < 0 or not line:
                    raise ValueError
            except ValueError:
                raise HttpParseError(400, "bad chunk size") from None
            if len(self.body) + n > self.max_body:
                raise HttpParseError(413, "body too large")
            if n == 0:
                self.state = "chunk_trailer"
            else:
                self.remaining, self.state = n, "chunk_data"
            return self._step() if self.buf else None
        if self.state == "chunk_data":
            if len(self.buf) < self.remaining + 2:
                return None
            self.body += self.buf[: self.remaining]
            if bytes(self.buf[self.remaining: self.remaining + 2]) != b"\r\n":
                raise HttpParseError(400, "chunk not terminated by CRLF")
            del self.buf[: self.remaining + 2]
            self.state = "chunk_size"
            return self._step() if self.buf else None
        if self.state == "chunk_trailer":
            i = self.buf.find(b"\r\n")
            if i < 0:
                return None
            if i == 0:
                del self.buf[:2]
                return self._finish()
            del self.buf[: i + 2]  # trailer fields are read and ignored
            return self._step() if self.buf else None
        raise AssertionError(self.state)

    def _parse_head(self, head: bytes):
        try:
            text = head.decode("latin-1")
        except Exception:  # pragma: no cover
            raise HttpParseError(400, "undecodable header")
        lines = text.split("\r\n")
        if len(lines) - 1 > self.MAX_FIELDS:
            raise HttpParseError(431, "too many header fields")
        first = lines[0]
        headers = Headers()
        for ln in lines[1:]:
            if ln[:1] in (" ", "\t"):
                raise HttpParseError(400, "obsolete line folding is not accepted")
            name, sep, value = ln.partition(":")
            if not sep or not TOKEN.match(name):
                raise HttpParseError(400, f"bad header line {ln[:40]!r}")
            headers.add(name, value.strip())
        if self.kind == "request":
            parts = first.split(" ")
            if len(parts) != 3 or not parts[0] or not parts[1] or not TOKEN.match(parts[0]):
                raise HttpParseError(400, "bad request line")
            if parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
                raise HttpParseError(505, "HTTP version not supported")
            if parts[1][0] not in "/*" and "://" not in parts[1]:
                raise HttpParseError(400, "bad request target")
            return Request(parts[0], parts[1], headers, b"", parts[2])
        parts = first.split(" ", 2)
        if len(parts) < 2 or parts[0] not in ("HTTP/1.0", "HTTP/1.1") or not parts[1].isdigit() or len(parts[1]) != 3:
            raise HttpParseError(502, "bad status line")
        return Response(int(parts[1]), headers, b"", parts[2] if len(parts) > 2 else "", parts[0])

    def _after_head(self):
        m, h = self.msg, self.msg.headers
        te, cl = h.get("transfer-encoding"), h.get_all("content-length")
        if te is not None and cl:
            raise HttpParseError(400, "both Transfer-Encoding and Content-Length (request smuggling guard)")
        if te is not None:
            if te.strip().lower() != "chunked":
                raise HttpParseError(501, "unsupported transfer coding")
            if self.kind == "response" and (self.head_only or m.status in (204, 304) or 100 <= m.status < 200):
                return self._finish()
            self.state = "chunk_size"
            return self._step() if self.buf else None
        if cl:
            vals = {c.strip() for c in ",".join(cl).split(",")}
            if len(vals) != 1 or not next(iter(vals)).isdigit():
                raise HttpParseError(400, "bad Content-Length")
            n = int(next(iter(vals)))
            if n > self.max_body:
                raise HttpParseError(413, "body too large")
            if self.kind == "response" and (self.head_only or m.status in (204, 304) or 100 <= m.status < 200):
                return self._finish()
            if n == 0:
                return self._finish()
            self.remaining, self.state = n, "body_len"
            return self._step() if self.buf else None
        if self.kind == "request":
            return self._finish()
        if self.head_only or m.status in (204, 304) or 100 <= m.status < 200:
            return self._finish()
        self.state = "body_close"
        return self._step() if self.buf else None


class App:
    """Tiny router: App.route('GET', '/files/<path:rest>', fn).  fn(req, **params) -> Response (or a generator)."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, re.Pattern, Callable]] = []

    def route(self, method: str, pattern: str, fn: Optional[Callable] = None):
        def build(f: Callable) -> Callable:
            rx = "^" + re.sub(r"<(?:path:)(\w+)>", r"(?P<\1>.+)", re.sub(r"<(\w+)>", r"(?P<\1>[^/]+)", pattern)) + "$"
            self.routes.append((method.upper(), re.compile(rx), f))
            return f
        return build(fn) if fn else build

    def __call__(self, req: Request):
        allowed = []
        for method, rx, fn in self.routes:
            m = rx.match(req.path)
            if not m:
                continue
            if method == req.method or (method == "GET" and req.method == "HEAD"):
                return fn(req, **m.groupdict())
            allowed.append(method)
        if allowed:
            r = text_response("method not allowed\n", 405)
            r.headers.set("Allow", ", ".join(sorted(set(allowed))))
            return r
        return text_response("not found\n", 404)


class _ServerConn:
    def __init__(self, server: "HttpServer", conn: TcpConn):
        self.server, self.conn = server, conn
        self.parser = Parser("request", max_body=server.max_body)
        self.queue: list[Request] = []
        self.busy = False
        self.eof = False
        self.dead = False
        conn.on_data = self.on_data
        conn.on_eof = self.on_eof
        conn.on_close = self.on_close

    def on_close(self, err) -> None:
        self.dead = True

    def on_eof(self) -> None:
        self.eof = True
        if not self.busy and not self.queue:
            self.conn.close()

    def on_data(self, data: bytes) -> None:
        if self.dead:
            return
        try:
            reqs = self.parser.feed(data)
        except HttpParseError as e:
            self.server.stats["parse_errors"] += 1
            self.queue.clear()
            self._write(text_response(e.message + "\n", e.status, Connection="close"), close=True, method="GET")
            return
        for r in reqs:
            r.peer = self.conn.peer
            self.queue.append(r)
        self._next()

    def _next(self) -> None:
        if self.busy or self.dead or not self.queue:
            return
        self.busy = True
        req = self.queue.pop(0)
        srv = self.server
        srv.stats["requests"] += 1
        try:
            result = srv.handler(req)
        except Exception as exc:  # a crashing handler is a 500, never a dead server
            srv.errors.append(repr(exc))
            self._respond(req, text_response("internal error\n", 500))
            return
        if is_generator(result):
            result = spawn(result)
        if isinstance(result, Future):
            def done(f: Future) -> None:
                if f.error is not None:
                    srv.errors.append(repr(f.error))
                    self._respond(req, text_response("internal error\n", 500))
                else:
                    self._respond(req, f.value)
            result.add_done_callback(done)
        else:
            self._respond(req, result)

    def _respond(self, req: Request, resp: Response) -> None:
        srv = self.server
        if not isinstance(resp, Response):
            srv.errors.append(f"handler returned {type(resp).__name__}")
            resp = text_response("internal error\n", 500)
        conn_hdr = (req.headers.get("connection") or "").lower()
        keep = (req.version == "HTTP/1.1" and "close" not in conn_hdr) or (req.version == "HTTP/1.0" and "keep-alive" in conn_hdr)
        keep = keep and not self.eof and (resp.headers.get("connection") or "").lower() != "close"
        self._write(resp, close=not keep, method=req.method)
        srv.log.append((srv.host.clock.now, req.peer[0], req.method, req.target, resp.status))
        srv.stats["by_status"][resp.status] = srv.stats["by_status"].get(resp.status, 0) + 1
        self.busy = False
        if keep:
            self._next()
            if not self.busy and self.eof and not self.queue:
                self.conn.close()

    def _write(self, resp: Response, close: bool, method: str) -> None:
        if self.dead:
            return
        h = resp.headers
        h.set("Server", self.server.name)
        h.set("Date", formatdate(EPOCH + self.server.host.clock.now / 1000.0, usegmt=True))
        if close:
            h.set("Connection", "close")
        elif "connection" not in h:
            h.set("Connection", "keep-alive")
        if method == "HEAD" and "content-length" not in h:
            h.set("Content-Length", str(len(resp.body)))
        try:
            self.conn.send(resp.to_bytes(head_only=(method == "HEAD")))
            if close:
                self.conn.close()
        except NetError:
            pass


class HttpServer:
    def __init__(self, host: Host, port: int, handler: Callable[[Request], Any], name: str = "sim-httpd/1.0",
                 max_body: int = 1 << 20):
        self.host, self.port, self.handler, self.name, self.max_body = host, port, handler, name, max_body
        self.stats: dict = {"connections": 0, "requests": 0, "parse_errors": 0, "by_status": {}}
        self.log: list[tuple] = []
        self.errors: list[str] = []
        host.tcp.listen(port, self._accept)

    def _accept(self, conn: TcpConn) -> None:
        self.stats["connections"] += 1
        _ServerConn(self, conn)

    def close(self) -> None:
        self.host.tcp.unlisten(self.port)


class _Ctx:
    conn: Optional[TcpConn] = None


class HttpClient:
    def __init__(self, host: Host, timeout: int = 8000, user_agent: str = "sim-http-client/1.0"):
        self.host, self.timeout, self.user_agent = host, timeout, user_agent
        self.stats = {"requests": 0, "redirects": 0, "errors": 0}

    def get(self, url: str, **kw) -> Future:
        return self.request("GET", url, **kw)

    def post(self, url: str, body: bytes | str = b"", **kw) -> Future:
        return self.request("POST", url, body=body, **kw)

    def put(self, url: str, body: bytes | str = b"", **kw) -> Future:
        return self.request("PUT", url, body=body, **kw)

    def delete(self, url: str, **kw) -> Future:
        return self.request("DELETE", url, **kw)

    def request(self, method: str, url: str, headers: Optional[dict] = None, body: bytes | str = b"",
                follow_redirects: bool = True, max_redirects: int = 5, timeout: Optional[int] = None) -> Future:
        if isinstance(body, str):
            body = body.encode("utf-8")
        timeout = self.timeout if timeout is None else timeout
        ctx = _Ctx()
        out = Future()
        self.stats["requests"] += 1
        clock = self.host.clock

        def expire() -> None:
            out.set_error(HttpTimeout(f"{method} {url} timed out after {timeout} ms"))  # first: reset() fires on_close
            if ctx.conn is not None:
                ctx.conn.reset()

        timer = clock.schedule(timeout, expire)
        inner = spawn(self._run(ctx, method.upper(), url, headers or {}, body, follow_redirects, max_redirects))

        def finish(f: Future) -> None:
            timer.cancel()
            if f.error is not None:
                self.stats["errors"] += 1
                out.set_error(f.error)
            else:
                out.set_result(f.value)

        inner.add_done_callback(finish)
        return out

    def _run(self, ctx: _Ctx, method: str, url: str, headers: dict, body: bytes, follow: bool, max_redirects: int):
        history: list[Response] = []
        t0 = self.host.clock.now
        while True:
            parts = urlsplit(url)
            if parts.scheme != "http":
                raise HttpClientError(f"unsupported scheme {parts.scheme!r}: only http:// exists here (no TLS is simulated)")
            if not parts.hostname:
                raise HttpClientError(f"no host in {url!r}")
            port = parts.port or 80
            ip = yield self.host.resolve(parts.hostname)
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            h = Headers([("Host", parts.hostname if port == 80 else f"{parts.hostname}:{port}"),
                         ("User-Agent", self.user_agent), ("Accept", "*/*"), ("Connection", "close")])
            for k, v in headers.items():
                h.set(k, v)
            req = Request(method, target, h, body)
            resp = yield self._exchange(ctx, ip, port, req)
            resp.url = url
            resp.elapsed_ms = self.host.clock.now - t0
            loc = resp.headers.get("location")
            if follow and resp.status in (301, 302, 303, 307, 308) and loc:
                if len(history) >= max_redirects:
                    raise HttpClientError(f"too many redirects (more than {max_redirects})")
                history.append(resp)
                self.stats["redirects"] += 1
                url = urljoin(url, loc)
                if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                    method, body = ("HEAD" if method == "HEAD" else "GET"), b""
                continue
            resp.history = history
            return resp

    def _exchange(self, ctx: _Ctx, ip: str, port: int, req: Request) -> Future:
        out = Future()
        cf = self.host.tcp.connect_future(ip, port)

        def connected(f: Future) -> None:
            if f.error is not None:
                out.set_error(f.error)
                return
            conn: TcpConn = f.value
            ctx.conn = conn
            parser = Parser("response", head_only=(req.method == "HEAD"))

            def on_data(d: bytes) -> None:
                if out.done:
                    return
                try:
                    msgs = parser.feed(d)
                except HttpParseError as e:
                    out.set_error(e)
                    conn.reset()
                    return
                if msgs:
                    out.set_result(msgs[0])
                    conn.close()

            def on_eof() -> None:
                if not out.done:
                    try:
                        m = parser.eof()
                    except HttpParseError as e:
                        out.set_error(e)
                    else:
                        if m is not None:
                            out.set_result(m)
                        else:
                            out.set_error(HttpClientError("connection closed before a response arrived"))
                conn.close()

            def on_close(err) -> None:
                if not out.done:
                    out.set_error(err or HttpClientError("connection closed before a response arrived"))

            conn.on_data, conn.on_eof, conn.on_close = on_data, on_eof, on_close
            conn.send(req.to_bytes())

        cf.add_done_callback(connected)
        return out
