import unittest

from internet_system.dns import StubResolver
from internet_system.net import IcmpError
from internet_system.tcp import ConnectionRefused, ConnectionTimeout
from internet_system.web import (App, Headers, HttpClient, HttpClientError, HttpParseError, HttpServer, HttpTimeout, Parser,
                                 Request, Response, chunked, json_response, reason, text_response)

from .helpers import SimCase, make_lab

CRLF = "\r\n"


def req_bytes(method="GET", target="/", headers=(), body=b"", version="HTTP/1.1"):
    h = "".join(f"{k}: {v}{CRLF}" for k, v in headers)
    return f"{method} {target} {version}{CRLF}{h}{CRLF}".encode() + body


def parse_req(data: bytes, **kw):
    return Parser("request", **kw).feed(data)


def parse_resp(data: bytes, eof=False, **kw):
    p = Parser("response", **kw)
    out = p.feed(data)
    if eof:
        m = p.eof()
        if m is not None:
            out.append(m)
    return out


class HeadersTests(unittest.TestCase):
    def test_case_insensitive_lookup(self):
        h = Headers([("Content-Type", "text/plain")])
        self.assertEqual((h.get("content-type"), h.get("CONTENT-TYPE")), ("text/plain", "text/plain"))
        self.assertIn("cOnTeNt-TyPe", h)

    def test_repeated_fields_join_with_commas(self):
        h = Headers([("Accept", "a"), ("accept", "b")])
        self.assertEqual((h.get("accept"), h.get_all("ACCEPT")), ("a, b", ["a", "b"]))

    def test_set_replaces_and_remove_removes(self):
        h = Headers([("X", "1"), ("x", "2")])
        h.set("X", "3")
        self.assertEqual(h.items(), [("X", "3")])
        h.remove("x")
        self.assertEqual(len(h), 0)

    def test_default_and_copy_independence(self):
        h = Headers([("A", "1")])
        c = h.copy()
        c.set("A", "2")
        self.assertEqual((h.get("a"), c.get("a"), h.get("zzz", "d")), ("1", "2", "d"))

    def test_order_is_preserved(self):
        h = Headers([("B", "1"), ("A", "2"), ("C", "3")])
        self.assertEqual([k for k, _ in h.items()], ["B", "A", "C"])


class MessageTests(unittest.TestCase):
    def test_request_serialises_with_content_length_for_post(self):
        raw = Request("POST", "/x", Headers([("Host", "h")]), b"abc").to_bytes()
        self.assertEqual(raw, b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc")

    def test_get_without_body_has_no_content_length(self):
        self.assertNotIn(b"Content-Length", Request("GET", "/", Headers([("Host", "h")])).to_bytes())

    def test_request_path_and_query(self):
        r = Request("GET", "/a%20b/c?x=1&y=&x=2")
        self.assertEqual((r.path, r.query), ("/a b/c", {"x": "2", "y": ""}))

    def test_response_serialisation_and_reason(self):
        raw = Response(404, Headers(), b"no").to_bytes()
        self.assertTrue(raw.startswith(b"HTTP/1.1 404 Not Found\r\n"))
        self.assertIn(b"Content-Length: 2", raw)
        self.assertEqual(reason(299), "Unknown")

    def test_204_and_1xx_get_no_content_length(self):
        self.assertNotIn(b"Content-Length", Response(204).to_bytes())

    def test_head_only_omits_body_but_keeps_length(self):
        raw = Response(200, Headers(), b"hello").to_bytes(head_only=True)
        self.assertTrue(raw.endswith(b"\r\n\r\n"))
        self.assertIn(b"Content-Length: 5", raw)

    def test_helpers(self):
        self.assertEqual(json_response({"b": 1, "a": 2}).body, b'{"a":2,"b":1}')
        self.assertEqual(text_response("x", 201).status, 201)
        self.assertEqual(Response(200, Headers(), b'{"k": [1]}').json(), {"k": [1]})

    def test_chunked_encoder(self):
        self.assertEqual(chunked(b"abcdef", 4), b"4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n")


class ParserRequestTests(unittest.TestCase):
    def test_simple_get(self):
        (r,) = parse_req(req_bytes("GET", "/hi?x=1", [("Host", "h")]))
        self.assertEqual((r.method, r.target, r.version, r.body, r.headers.get("host")), ("GET", "/hi?x=1", "HTTP/1.1", b"", "h"))

    def test_content_length_body(self):
        (r,) = parse_req(req_bytes("POST", "/", [("Content-Length", "5")], b"hello"))
        self.assertEqual(r.body, b"hello")

    def test_pipelined_requests(self):
        two = req_bytes("GET", "/a") + req_bytes("POST", "/b", [("Content-Length", "2")], b"xy") + req_bytes("GET", "/c")
        self.assertEqual([(r.target, r.body) for r in parse_req(two)], [("/a", b""), ("/b", b"xy"), ("/c", b"")])

    def test_one_byte_at_a_time_gives_the_same_messages(self):
        data = (req_bytes("POST", "/a", [("Content-Length", "11"), ("X", "y")], b"hello world")
                + req_bytes("POST", "/b", [("Transfer-Encoding", "chunked")], chunked(b"chunky body here", 5))
                + req_bytes("GET", "/c"))
        whole = parse_req(data)
        p, parts = Parser("request"), []
        for i in range(len(data)):
            parts += p.feed(data[i:i + 1])
        self.assertEqual([(r.target, r.body) for r in parts], [(r.target, r.body) for r in whole])
        self.assertEqual(len(parts), 3)

    def test_every_split_point_of_one_message(self):
        data = req_bytes("POST", "/s", [("Content-Length", "6")], b"abcdef")
        for i in range(1, len(data)):
            p = Parser("request")
            out = p.feed(data[:i]) + p.feed(data[i:])
            self.assertEqual([(r.target, r.body) for r in out], [("/s", b"abcdef")], i)

    def test_chunked_body_with_extensions_and_trailers(self):
        body = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nTrailer-X: y\r\n\r\n"
        (r,) = parse_req(req_bytes("POST", "/", [("Transfer-Encoding", "chunked")], body))
        self.assertEqual(r.body, b"Wikipedia")

    def test_chunk_size_is_hex(self):
        body = b"a\r\n0123456789\r\n0\r\n\r\n"
        (r,) = parse_req(req_bytes("POST", "/", [("Transfer-Encoding", "chunked")], body))
        self.assertEqual(len(r.body), 10)

    def test_bad_requests_are_rejected_with_a_status(self):
        cases = {
            "bad request line": (b"GET /\r\n\r\n", 400),
            "version": (b"GET / HTTP/2.0\r\n\r\n", 505),
            "target": (b"GET nothing HTTP/1.1\r\n\r\n", 400),
            "no colon": (b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n", 400),
            "space in name": (b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n", 400),
            "obs-fold": (b"GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n", 400),
            "bad length": (b"POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n", 400),
            "negative length": (b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", 400),
            "conflicting lengths": (b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx", 400),
            "TE and CL": (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n", 400),
            "unknown coding": (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
            "bad chunk size": (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 400),
            "chunk not terminated": (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n", 400),
            "too big declared": (b"POST / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n", 413),
        }
        for name, (data, status) in cases.items():
            with self.subTest(name), self.assertRaises(HttpParseError) as cm:
                parse_req(data)
            self.assertEqual(cm.exception.status, status, name)

    def test_identical_duplicate_content_lengths_are_accepted(self):
        (r,) = parse_req(b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi")
        self.assertEqual(r.body, b"hi")

    def test_oversized_header_section(self):
        with self.assertRaises(HttpParseError) as cm:
            parse_req(b"GET / HTTP/1.1\r\n" + b"X: " + b"a" * 20000)
        self.assertEqual(cm.exception.status, 431)

    def test_too_many_header_fields(self):
        data = req_bytes("GET", "/", [(f"H{i}", "v") for i in range(150)])
        with self.assertRaises(HttpParseError) as cm:
            parse_req(data)
        self.assertEqual(cm.exception.status, 431)

    def test_chunked_body_over_limit(self):
        data = req_bytes("POST", "/", [("Transfer-Encoding", "chunked")], chunked(b"x" * 300, 100))
        with self.assertRaises(HttpParseError) as cm:
            parse_req(data, max_body=200)
        self.assertEqual(cm.exception.status, 413)

    def test_http_1_0_is_accepted(self):
        (r,) = parse_req(req_bytes("GET", "/", version="HTTP/1.0"))
        self.assertEqual(r.version, "HTTP/1.0")

    def test_truncated_message_at_eof_is_an_error(self):
        p = Parser("request")
        p.feed(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc")
        with self.assertRaises(HttpParseError):
            p.eof()

    def test_clean_eof_between_messages(self):
        p = Parser("request")
        p.feed(req_bytes("GET", "/"))
        self.assertIsNone(p.eof())


class ParserResponseTests(unittest.TestCase):
    def test_content_length_response(self):
        (r,) = parse_resp(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
        self.assertEqual((r.status, r.reason_phrase, r.body), (200, "OK", b"abc"))

    def test_read_until_close(self):
        out = parse_resp(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\npartial body", eof=True)
        self.assertEqual([r.body for r in out], [b"partial body"])

    def test_head_response_has_no_body_despite_length(self):
        out = parse_resp(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n", head_only=True)
        self.assertEqual(out[0].body, b"")

    def test_204_304_and_1xx_have_no_body(self):
        for status in (204, 304, 100):
            with self.subTest(status):
                out = parse_resp(f"HTTP/1.1 {status} X\r\nContent-Length: 5\r\n\r\n".encode())
                self.assertEqual((out[0].status, out[0].body), (status, b""))

    def test_chunked_response(self):
        data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked(b"streamed", 3)
        self.assertEqual(parse_resp(data)[0].body, b"streamed")

    def test_bad_status_lines(self):
        for bad in (b"HTTP/1.1\r\n\r\n", b"HTTP/9 200 OK\r\n\r\n", b"HTTP/1.1 20 OK\r\n\r\n", b"HTTP/1.1 abc OK\r\n\r\n", b"garbage\r\n\r\n"):
            with self.subTest(bad), self.assertRaises(HttpParseError):
                parse_resp(bad)

    def test_status_line_without_reason(self):
        (r,) = parse_resp(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(r.status, 200)

    def test_roundtrip_of_serialised_response(self):
        resp = Response(201, Headers([("X-A", "b")]), b"payload")
        (back,) = parse_resp(resp.to_bytes())
        self.assertEqual((back.status, back.headers.get("x-a"), back.body), (201, "b", b"payload"))


class AppTests(unittest.TestCase):
    def setUp(self):
        self.app = App()
        self.app.route("GET", "/items/<id>", lambda r, id: text_response(f"item {id}"))
        self.app.route("PUT", "/items/<id>", lambda r, id: text_response(f"put {id}"))
        self.app.route("GET", "/files/<path:rest>", lambda r, rest: text_response(rest))
        self.app.route("GET", "/", lambda r: text_response("root"))

    def call(self, method, path):
        return self.app(Request(method, path))

    def test_parameters(self):
        self.assertEqual(self.call("GET", "/items/7").text(), "item 7")

    def test_path_parameter_spans_slashes(self):
        self.assertEqual(self.call("GET", "/files/a/b/c.txt").text(), "a/b/c.txt")

    def test_single_segment_parameter_does_not_span_slashes(self):
        self.assertEqual(self.call("GET", "/items/1/2").status, 404)

    def test_404_and_405_with_allow(self):
        self.assertEqual(self.call("GET", "/nothing").status, 404)
        r = self.call("DELETE", "/items/1")
        self.assertEqual((r.status, r.headers.get("allow")), (405, "GET, PUT"))

    def test_head_is_served_by_get_routes(self):
        self.assertEqual(self.call("HEAD", "/").status, 200)

    def test_url_decoding_of_the_path(self):
        self.assertEqual(self.call("GET", "/files/a%20b").text(), "a b")

    def test_decorator_form(self):
        app = App()

        @app.route("GET", "/x")
        def x(req):
            return text_response("deco")

        self.assertEqual(app(Request("GET", "/x")).text(), "deco")


class ServerClientTests(SimCase):
    def setUp(self):
        super().setUp()
        self.lab = make_lab()
        self.app = App()
        self.app.route("GET", "/hello", lambda r: text_response("hello"))
        self.app.route("POST", "/echo", lambda r: Response(200, Headers([("X-Len", str(len(r.body)))]), r.body))
        self.app.route("GET", "/boom", self._boom)
        self.app.route("GET", "/slow", self._slow)
        self.app.route("GET", "/who", lambda r: text_response(r.peer[0]))
        self.app.route("GET", "/r1", lambda r: Response(301, Headers([("Location", "/r2")])))
        self.app.route("GET", "/r2", lambda r: Response(302, Headers([("Location", "http://10.0.2.10/hello")])))
        self.app.route("POST", "/post-redirect", lambda r: Response(302, Headers([("Location", "/method")])))
        self.app.route("POST", "/307", lambda r: Response(307, Headers([("Location", "/method")])))
        self.app.route("POST", "/303", lambda r: Response(303, Headers([("Location", "/method")])))
        self.app.route("GET", "/method", lambda r: text_response(r.method))
        self.app.route("PUT", "/method", lambda r: text_response(r.method + ":" + r.text()))
        self.app.route("POST", "/method", lambda r: text_response(r.method + ":" + r.text()))
        self.app.route("GET", "/loop", lambda r: Response(302, Headers([("Location", "/loop")])))
        self.app.route("GET", "/rel", lambda r: Response(302, Headers([("Location", "../hello")])))
        self.app.route("GET", "/big", lambda r: Response(200, Headers(), b"B" * 90_000))
        self.server = HttpServer(self.lab.b, 80, self.app)
        self.client = HttpClient(self.lab.a)
        StubResolver(self.lab.a, "10.0.2.1")
        self.lab.a.stub.hosts["srv.test"] = "10.0.2.10"
        self.url = "http://10.0.2.10"

    def _boom(self, req):
        raise RuntimeError("handler bug")

    def _slow(self, req):
        from internet_system.sim import sleep
        yield sleep(self.lab.inet.clock, 500)
        return text_response("finally")

    def go(self, method, path, **kw):
        return self.lab.inet.wait(self.client.request(method, self.url + path, **kw))

    def test_get(self):
        r = self.go("GET", "/hello")
        self.assertEqual((r.status, r.text(), r.headers.get("server")), (200, "hello", "sim-httpd/1.0"))
        self.assertEqual(r.url, self.url + "/hello")

    def test_date_header_uses_virtual_time(self):
        r = self.go("GET", "/hello")
        self.assertTrue(r.headers.get("date").startswith("Mon, 14 Dec 2026 12:00:0"))

    def test_post_body_round_trip(self):
        r = self.go("POST", "/echo", body=b"\x00\x01binary\xff")
        self.assertEqual((r.body, r.headers.get("x-len")), (b"\x00\x01binary\xff", "9"))

    def test_large_response_body(self):
        r = self.go("GET", "/big")
        self.assertEqual(r.body, b"B" * 90_000)

    def test_large_request_body(self):
        r = self.go("POST", "/echo", body=b"u" * 200_000)
        self.assertEqual(len(r.body), 200_000)

    def test_peer_address_is_the_tcp_source(self):
        self.assertEqual(self.go("GET", "/who").text(), "10.0.1.10")

    def test_hostname_resolution_and_host_header(self):
        seen = []
        self.app.route("GET", "/host", lambda r: (seen.append(r.headers.get("host")), text_response("ok"))[1])
        self.lab.inet.wait(self.client.get("http://srv.test/host"))
        self.assertEqual(seen, ["srv.test"])

    def test_nondefault_port_in_host_header(self):
        seen = []
        HttpServer(self.lab.b, 8080, lambda r: (seen.append(r.headers.get("host")), text_response("ok"))[1])
        self.lab.inet.wait(self.client.get("http://10.0.2.10:8080/"))
        self.assertEqual(seen, ["10.0.2.10:8080"])

    def test_head_request_has_headers_and_no_body(self):
        r = self.go("HEAD", "/hello")
        self.assertEqual((r.status, r.body, r.headers.get("content-length")), (200, b"", "5"))

    def test_404_and_405(self):
        self.assertEqual(self.go("GET", "/nope").status, 404)
        self.assertEqual(self.go("DELETE", "/hello").status, 405)

    def test_handler_exception_is_a_500_and_server_survives(self):
        self.assertEqual(self.go("GET", "/boom").status, 500)
        self.assertEqual(self.go("GET", "/hello").status, 200)
        self.assertEqual(len(self.server.errors), 1)

    def test_generator_handler_may_wait(self):
        r = self.go("GET", "/slow")
        self.assertEqual(r.text(), "finally")
        self.assertGreaterEqual(r.elapsed_ms, 500)

    def test_redirect_chain_is_followed_and_recorded(self):
        r = self.go("GET", "/r1")
        self.assertEqual((r.status, [h.status for h in r.history], r.url), (200, [301, 302], "http://10.0.2.10/hello"))

    def test_redirects_can_be_switched_off(self):
        r = self.go("GET", "/r1", follow_redirects=False)
        self.assertEqual((r.status, r.headers.get("location")), (301, "/r2"))

    def test_302_after_post_becomes_get_and_drops_the_body(self):
        self.assertEqual(self.go("POST", "/post-redirect", body=b"data").text(), "GET")

    def test_303_becomes_get(self):
        self.assertEqual(self.go("POST", "/303", body=b"data").text(), "GET")

    def test_307_keeps_method_and_body(self):
        self.assertEqual(self.go("POST", "/307", body=b"data").text(), "POST:data")

    def test_relative_location_is_resolved(self):
        self.assertEqual(self.go("GET", "/rel").text(), "hello")

    def test_redirect_loop_is_cut_off(self):
        with self.assertRaises(HttpClientError) as cm:
            self.go("GET", "/loop", max_redirects=3)
        self.assertIn("too many redirects", str(cm.exception))

    def test_keep_alive_serves_many_requests_on_one_connection(self):
        got = bytearray()
        conn = self.lab.inet.wait(self.lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.on_data = got.extend
        conn.send(req_bytes("GET", "/hello", [("Host", "x")]) * 5)
        self.lab.inet.settle(1000)
        self.assertEqual(got.count(b"HTTP/1.1 200 OK"), 5)
        self.assertEqual((self.server.stats["connections"], self.server.stats["requests"]), (1, 5))
        self.assertIn(b"Connection: keep-alive", got)

    def test_connection_close_is_honoured(self):
        got, closed = bytearray(), []
        conn = self.lab.inet.wait(self.lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.on_data, conn.on_eof, conn.on_close = got.extend, conn.close, closed.append
        conn.send(req_bytes("GET", "/hello", [("Host", "x"), ("Connection", "close")]))
        self.lab.inet.settle(2000)
        self.assertIn(b"Connection: close", got)
        self.assertEqual(closed, [None])

    def test_http_1_0_closes_by_default(self):
        got, closed = bytearray(), []
        conn = self.lab.inet.wait(self.lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.on_data, conn.on_eof, conn.on_close = got.extend, conn.close, closed.append
        conn.send(req_bytes("GET", "/hello", version="HTTP/1.0"))
        self.lab.inet.settle(2000)
        self.assertEqual(closed, [None])

    def test_malformed_request_gets_400_and_close(self):
        got, closed = bytearray(), []
        conn = self.lab.inet.wait(self.lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.on_data, conn.on_eof, conn.on_close = got.extend, conn.close, closed.append
        conn.send(b"NONSENSE\r\n\r\n")
        self.lab.inet.settle(2000)
        self.assertTrue(bytes(got).startswith(b"HTTP/1.1 400"))
        self.assertEqual(self.server.stats["parse_errors"], 1)
        self.assertEqual(self.go("GET", "/hello").status, 200)

    def test_body_over_server_limit_is_413(self):
        srv = HttpServer(self.lab.b, 81, self.app, max_body=1000)
        r = self.lab.inet.wait(self.client.post("http://10.0.2.10:81/echo", body=b"z" * 5000))
        self.assertEqual(r.status, 413)

    def test_log_and_stats(self):
        self.go("GET", "/hello")
        self.go("GET", "/nope")
        self.assertEqual([e[2:] for e in self.server.log], [("GET", "/hello", 200), ("GET", "/nope", 404)])
        self.assertEqual(self.server.stats["by_status"], {200: 1, 404: 1})

    def test_https_is_refused(self):
        with self.assertRaises(HttpClientError) as cm:
            self.lab.inet.wait(self.client.get("https://10.0.2.10/hello"))
        self.assertIn("TLS", str(cm.exception))

    def test_other_schemes_and_missing_host(self):
        for url in ("ftp://10.0.2.10/x", "http:///nohost", "10.0.2.10/hello"):
            with self.subTest(url), self.assertRaises(HttpClientError):
                self.lab.inet.wait(self.client.get(url))

    def test_connection_refused_surfaces(self):
        with self.assertRaises(ConnectionRefused):
            self.lab.inet.wait(self.client.get("http://10.0.2.10:9/"))

    def test_unresolvable_name_surfaces_as_dns_error(self):
        from internet_system.dns import DnsError
        self.lab.a.stub.hosts.clear()
        self.lab.b.up = False
        with self.assertRaises(DnsError):
            self.lab.inet.wait(self.client.get("http://srv.test/hello"))

    def test_overall_timeout_aborts_a_slow_handler(self):
        with self.assertRaises(HttpTimeout):
            self.go("GET", "/slow", timeout=200)
        self.lab.inet.settle(5000)
        self.assertEqual(self.lab.a.tcp.conns, {})

    def test_timeout_when_the_network_black_holes_mid_request(self):
        self.lab.inet.clock.schedule(0, setattr, self.lab.s3, "loss", 1.0)
        with self.assertRaises((HttpTimeout, ConnectionTimeout)):
            self.go("GET", "/hello", timeout=3000)

    def test_unreachable_destination(self):
        self.lab.s3.up = False
        self.lab.inet.converge()
        with self.assertRaises(IcmpError):
            self.go("GET", "/hello")

    def test_server_closing_early_is_reported(self):
        def rude(conn):
            conn.on_data = lambda d: conn.close()
            conn.on_eof = conn.close

        self.lab.b.tcp.listen(82, rude)
        with self.assertRaises(HttpClientError):
            self.lab.inet.wait(self.client.get("http://10.0.2.10:82/"))

    def test_garbage_response_is_an_error(self):
        def garbage(conn):
            conn.on_data = lambda d: (conn.send(b"this is not http\r\n\r\n"), conn.close())

        self.lab.b.tcp.listen(83, garbage)
        with self.assertRaises(HttpParseError):
            self.lab.inet.wait(self.client.get("http://10.0.2.10:83/"))

    def test_read_until_close_response(self):
        def old(conn):
            conn.on_data = lambda d: (conn.send(b"HTTP/1.0 200 OK\r\n\r\nno length here"), conn.close())

        self.lab.b.tcp.listen(84, old)
        r = self.lab.inet.wait(self.client.get("http://10.0.2.10:84/"))
        self.assertEqual(r.text(), "no length here")

    def test_client_stats(self):
        self.go("GET", "/r1")
        self.assertEqual((self.client.stats["requests"], self.client.stats["redirects"]), (1, 2))

    def test_concurrent_requests_do_not_interfere(self):
        futs = [self.client.post(self.url + "/echo", body=f"msg{i}".encode() * 700) for i in range(8)]
        self.lab.inet.clock.run_until(lambda: all(f.done for f in futs))
        for i, f in enumerate(futs):
            self.assertEqual(f.result().body, f"msg{i}".encode() * 700)


if __name__ == "__main__":
    unittest.main()
