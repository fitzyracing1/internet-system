import unittest

from internet_system.net import AclRule, IcmpError, NoRoute
from internet_system.tcp import (CLOSED, ESTABLISHED, ConnectionRefused, ConnectionReset, ConnectionTimeout, TcpError)

from .helpers import SimCase, make_lab


def serve_collect(host, port=80, reply=None, close_on_eof=True):
    got = {"data": bytearray(), "conns": [], "eof": 0, "closed": []}

    def accept(c):
        got["conns"].append(c)
        c.on_data = lambda d: (got["data"].extend(d), reply(c, d) if reply else None)

        def eof():
            got["eof"] += 1
            if close_on_eof:
                c.close()

        c.on_eof = eof
        c.on_close = lambda e: got["closed"].append(e)

    host.tcp.listen(port, accept)
    return got


def transfer(lab, data, **kw):
    got = serve_collect(lab.b)
    conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
    conn.send(data)
    conn.close()
    lab.inet.clock.run_for(kw.get("settle", 120_000))
    return bytes(got["data"]), conn, got


class HandshakeTests(SimCase):
    def test_three_way_handshake_and_states(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        self.assertEqual(conn.state, ESTABLISHED)
        lab.inet.settle(100)
        self.assertEqual(len(got["conns"]), 1)
        self.assertEqual(got["conns"][0].state, ESTABLISHED)
        flags = [p.flags for _, ev, seg, _, _, p in lab.inet.trace if ev == "tx" and seg == "s1" and p.proto == "tcp"]
        self.assertEqual(flags[0], frozenset({"SYN"}))
        self.assertEqual(flags[1], frozenset({"SYN", "ACK"}))
        self.assertEqual(flags[2], frozenset({"ACK"}))

    def test_sequence_numbers_follow_the_isn(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        lab.inet.settle(100)
        peer = lab.b.tcp.conns[(conn.raddr, 80, conn.laddr, conn.lport)]
        self.assertEqual(conn.snd_una, conn.iss + 1)
        self.assertEqual(conn.rcv_nxt, peer.iss + 1)
        self.assertEqual(peer.rcv_nxt, conn.iss + 1)

    def test_accept_callback_fires_once_per_connection(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        for _ in range(3):
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        lab.inet.settle(100)
        self.assertEqual(len(got["conns"]), 3)

    def test_connect_to_closed_port_is_refused_with_rst(self):
        lab = make_lab()
        with self.assertRaises(ConnectionRefused):
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 81))
        self.assertEqual(lab.b.tcp.stats["resets_sent"], 1)
        self.assertEqual(lab.a.tcp.conns, {})

    def test_rst_is_never_answered_with_rst(self):
        lab = make_lab()
        with self.assertRaises(ConnectionRefused):
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 81))
        lab.inet.settle(1000)
        self.assertEqual(lab.a.tcp.stats["resets_sent"], 0)

    def test_connect_without_route(self):
        lab = make_lab()
        lab.a.routes = []
        with self.assertRaises(NoRoute):
            lab.a.tcp.connect("172.16.0.1", 80)
        with self.assertRaises(NoRoute):
            lab.inet.wait(lab.a.tcp.connect_future("172.16.0.1", 80))

    def test_icmp_unreachable_fails_the_connect_immediately(self):
        lab = make_lab()
        lab.r2.acl = [AclRule("deny", proto="tcp")]
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        self.assertEqual(cm.exception.kind, "admin-prohibited")
        self.assertLess(lab.inet.clock.now, 100)

    def test_black_hole_connect_times_out_after_exponential_backoff(self):
        lab = make_lab()
        serve_collect(lab.b)
        lab.s3.loss = 1.0
        with self.assertRaises(ConnectionTimeout):
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        self.assertEqual(lab.inet.clock.now, 250 + 500 + 1000 + 2000 + 4000)

    def test_listening_twice_on_a_port_is_an_error(self):
        lab = make_lab()
        lab.b.tcp.listen(80, lambda c: None)
        with self.assertRaises(TcpError):
            lab.b.tcp.listen(80, lambda c: None)
        lab.b.tcp.unlisten(80)
        lab.b.tcp.listen(80, lambda c: None)

    def test_full_backlog_drops_syns(self):
        lab = make_lab()
        lab.b.tcp.listen(80, lambda c: None, backlog=0)
        with self.assertRaises(ConnectionTimeout):
            lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        self.assertGreaterEqual(lab.b.tcp.stats["syn_dropped"], 1)

    def test_duplicate_syn_does_not_create_a_second_connection(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        orig = lab.s1.transmit

        def dup(src, nh, pkt):
            orig(src, nh, pkt)
            return orig(src, nh, pkt)

        lab.s1.transmit = dup
        lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        lab.inet.settle(500)
        self.assertEqual(len(got["conns"]), 1)

    def test_ports_in_use_are_tracked(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        self.assertTrue(lab.a.tcp.port_in_use(conn.lport))
        self.assertTrue(lab.b.tcp.port_in_use(80))
        self.assertFalse(lab.b.tcp.port_in_use(81))


class StreamTests(SimCase):
    def test_small_message_both_ways(self):
        lab = make_lab()
        got = serve_collect(lab.b, reply=lambda c, d: c.send(d[::-1]))
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        back = bytearray()
        conn.on_data = back.extend
        conn.send(b"hello")
        lab.inet.settle(500)
        self.assertEqual((bytes(got["data"]), bytes(back)), (b"hello", b"olleh"))

    def test_large_transfer_is_segmented_by_mss(self):
        lab = make_lab()
        data = bytes(i % 251 for i in range(200_000))
        got, conn, _ = transfer(lab, data)
        self.assertEqual(got, data)
        sizes = [len(p.payload) for _, ev, seg, _, _, p in lab.inet.trace if ev == "tx" and seg == "s1" and p.proto == "tcp" and p.src == "10.0.1.10"]
        self.assertEqual(max(sizes), lab.a.tcp.mss)
        self.assertEqual(conn.stats["bytes_tx"], 200_000)

    def test_clean_path_never_retransmits(self):
        lab = make_lab()
        _, conn, _ = transfer(lab, b"x" * 50_000)
        self.assertEqual(conn.stats["retransmits"], 0)
        self.assertEqual(conn.stats["fast_retransmits"], 0)

    def test_inflight_never_exceeds_the_window(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.send(b"y" * 100_000)
        self.assertLessEqual(len(conn.inflight), lab.a.tcp.cwnd)
        peak = 0
        while lab.inet.clock.step() and not conn.closed and conn.sendbuf:
            peak = max(peak, len(conn.inflight))
        self.assertLessEqual(peak, lab.a.tcp.cwnd)

    def test_integrity_under_loss_for_many_seeds(self):
        data = bytes((i * 7) % 256 for i in range(60_000))
        for seed in range(1, 7):
            with self.subTest(seed=seed):
                lab = make_lab(seed=seed, loss=0.1)
                got, conn, _ = transfer(lab, data)
                self.assertEqual(got, data)

    def test_integrity_under_reordering(self):
        data = bytes((i * 13) % 256 for i in range(80_000))
        lab = make_lab(seed=3, jitter=25)
        got, conn, srv = transfer(lab, data)
        self.assertEqual(got, data)
        peer = srv["conns"][0]
        self.assertGreater(peer.stats["ooo_buffered"], 0)

    def test_integrity_when_every_packet_is_duplicated(self):
        lab = make_lab()
        orig = lab.s3.transmit

        def dup(src, nh, pkt):
            orig(src, nh, pkt)
            return orig(src, nh, pkt)

        lab.s3.transmit = dup
        data = b"duplicate me " * 4000
        got, _, _ = transfer(lab, data)
        self.assertEqual(got, data)

    def test_fast_retransmit_on_three_duplicate_acks(self):
        lab = make_lab()
        orig, state = lab.s3.transmit, {"n": 0}

        def drop_third_data(src, nh, pkt):
            if pkt.proto == "tcp" and pkt.payload and pkt.src == "10.0.1.10":
                state["n"] += 1
                if state["n"] == 3:
                    return "loss"
            return orig(src, nh, pkt)

        lab.s3.transmit = drop_third_data
        data = bytes(range(256)) * 80
        got, conn, _ = transfer(lab, data)
        self.assertEqual(got, data)
        self.assertGreaterEqual(conn.stats["fast_retransmits"], 1)

    def test_rto_adapts_to_measured_rtt(self):
        lab = make_lab()
        _, conn, _ = transfer(lab, b"z" * 30_000)
        self.assertIsNotNone(conn.srtt)
        self.assertGreaterEqual(conn.rto, lab.a.tcp.rto_min)
        self.assertLessEqual(conn.rto, lab.a.tcp.rto_max)
        self.assertTrue(abs(conn.srtt - 20) <= 12, conn.srtt)

    def test_ten_concurrent_connections_do_not_mix_data(self):
        lab = make_lab(seed=2, loss=0.03)
        results = {}

        def accept(c):
            buf = bytearray()
            c.on_data = buf.extend
            c.on_eof = lambda: (results.__setitem__(bytes(buf[:2]), bytes(buf)), c.close())

        lab.b.tcp.listen(80, accept)
        conns = [lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80)) for _ in range(10)]
        for i, c in enumerate(conns):
            c.send(f"{i:02d}".encode() + bytes([i]) * 9000)
            c.close()
        lab.inet.clock.run_for(60_000)
        self.assertEqual(len(results), 10)
        for i in range(10):
            self.assertEqual(results[f"{i:02d}".encode()], f"{i:02d}".encode() + bytes([i]) * 9000)

    def test_thirty_short_connections_with_jitter_and_loss_all_close(self):
        lab = make_lab(seed=9, jitter=15, loss=0.05)
        got = serve_collect(lab.b)
        conns = []
        for i in range(30):
            c = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
            c.send(b"q" * 1500)
            c.close()
            conns.append(c)
        lab.inet.clock.run_for(120_000)
        self.assertEqual(lab.a.tcp.conns, {})
        self.assertEqual(lab.b.tcp.conns, {})
        self.assertEqual(len(got["data"]), 30 * 1500)

    def test_send_before_established_is_queued(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        conn = lab.a.tcp.connect("10.0.2.10", 80)
        conn.send(b"early")
        lab.inet.settle(500)
        self.assertEqual(bytes(got["data"]), b"early")


class CloseTests(SimCase):
    def test_orderly_close_from_the_client_leaves_nothing_behind(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        closed = []
        conn.on_close = closed.append
        conn.close()
        lab.inet.settle(5000)
        self.assertEqual(got["eof"], 1)
        self.assertEqual(closed, [None])
        self.assertEqual((lab.a.tcp.conns, lab.b.tcp.conns), ({}, {}))
        self.assertEqual(conn.state, CLOSED)

    def test_close_flushes_queued_data_before_fin(self):
        lab = make_lab()
        data = b"flush me " * 3000
        got, conn, srv = transfer(lab, data)
        self.assertEqual(got, data)
        self.assertEqual(srv["eof"], 1)

    def test_half_close_server_can_still_reply(self):
        lab = make_lab()
        got = serve_collect(lab.b, close_on_eof=False)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        back, eof = bytearray(), []
        conn.on_data, conn.on_eof = back.extend, lambda: eof.append(1)
        conn.send(b"request")
        conn.close()
        lab.inet.settle(500)
        self.assertEqual(got["eof"], 1)
        srv = got["conns"][0]
        srv.send(b"late reply")
        srv.close()
        lab.inet.settle(5000)
        self.assertEqual((bytes(back), eof), (b"late reply", [1]))
        self.assertEqual((lab.a.tcp.conns, lab.b.tcp.conns), ({}, {}))

    def test_close_is_idempotent_and_send_after_close_fails(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.close()
        conn.close()
        with self.assertRaises(TcpError):
            conn.send(b"too late")
        lab.inet.settle(5000)
        with self.assertRaises(TcpError):
            conn.send(b"still closed")

    def test_reset_tells_the_peer(self):
        lab = make_lab()
        got = serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        lab.inet.settle(100)
        conn.reset()
        lab.inet.settle(500)
        self.assertEqual(len(got["closed"]), 1)
        self.assertIsInstance(got["closed"][0], ConnectionReset)
        self.assertEqual((lab.a.tcp.conns, lab.b.tcp.conns), ({}, {}))

    def test_dead_peer_ends_in_a_timeout_with_data_in_flight(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        errs = []
        conn.on_close = errs.append
        lab.s3.loss = 1.0
        conn.send(b"into the void")
        lab.inet.clock.run_for(300_000)
        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], ConnectionTimeout)
        self.assertGreater(conn.stats["retransmits"], 5)

    def test_stray_segment_to_unknown_connection_gets_rst(self):
        lab = make_lab()
        serve_collect(lab.b)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        lab.inet.settle(100)
        lab.b.tcp.conns.clear()  # the server forgot the connection (a reboot)
        errs = []
        conn.on_close = errs.append
        conn.send(b"anyone there?")
        lab.inet.settle(1000)
        self.assertIsInstance(errs[0], ConnectionReset)

    def test_time_wait_is_cleaned_up(self):
        lab = make_lab()
        got = serve_collect(lab.b, close_on_eof=False)
        conn = lab.inet.wait(lab.a.tcp.connect_future("10.0.2.10", 80))
        conn.close()
        lab.inet.settle(200)
        got["conns"][0].close()
        lab.inet.settle(100)
        self.assertIn(conn.state, ("TIME_WAIT", CLOSED))
        lab.inet.settle(2000)
        self.assertEqual(lab.a.tcp.conns, {})


if __name__ == "__main__":
    unittest.main()
