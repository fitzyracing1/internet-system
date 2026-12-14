import ipaddress
import unittest

from internet_system.net import (ADMIN_PROHIBITED, ECHO, AclRule, IcmpError, Internet, NetError, NoRoute, Packet,
                                 PingTimeout)
from internet_system.sim import SimTimeout

from .helpers import SimCase, make_lab


class PacketTests(unittest.TestCase):
    def test_size_counts_header_and_payload(self):
        self.assertEqual(Packet("1.1.1.1", "2.2.2.2", "udp", payload=b"abc").size, 43)

    def test_packets_are_immutable(self):
        p = Packet("1.1.1.1", "2.2.2.2", "udp")
        with self.assertRaises(Exception):
            p.ttl = 3

    def test_describe_tcp_orders_flags(self):
        p = Packet("1.1.1.1", "2.2.2.2", "tcp", 1000, 80, flags=frozenset({"ACK", "SYN"}))
        self.assertIn("[SYN|ACK]", p.describe())

    def test_describe_udp_and_icmp(self):
        self.assertIn("udp 1.1.1.1:5 > 2.2.2.2:6", Packet("1.1.1.1", "2.2.2.2", "udp", 5, 6).describe())
        self.assertIn("echo-request", Packet("1.1.1.1", "2.2.2.2", "icmp", icmp=ECHO, ident=4).describe())

    def test_acl_rule_matching(self):
        p = Packet("10.1.1.5", "10.2.2.5", "tcp", 1, 80)
        self.assertTrue(AclRule("deny", src="10.1.1.0/24", dst="10.2.2.0/24", proto="tcp", dport=80).matches(p))
        self.assertFalse(AclRule("deny", dport=81).matches(p))
        self.assertFalse(AclRule("deny", proto="udp").matches(p))
        self.assertFalse(AclRule("deny", src="10.9.0.0/16").matches(p))
        self.assertTrue(AclRule("permit").matches(p))


class SegmentTests(unittest.TestCase):
    def setUp(self):
        self.inet = Internet()
        self.seg = self.inet.segment("lan", "10.0.0.0/24")

    def test_attach_valid_address(self):
        h = self.inet.host("h")
        self.assertEqual(self.inet.connect(h, "lan", "10.0.0.5").ip, "10.0.0.5")
        self.assertIn("10.0.0.5", self.seg.ifaces)

    def test_attach_outside_network_rejected(self):
        with self.assertRaises(NetError):
            self.inet.connect(self.inet.host("h"), "lan", "10.0.1.5")

    def test_attach_network_and_broadcast_address_rejected(self):
        for ip in ("10.0.0.0", "10.0.0.255"):
            with self.assertRaises(NetError):
                self.inet.connect(self.inet.host(f"h{ip}"), "lan", ip)

    def test_duplicate_address_rejected(self):
        self.inet.connect(self.inet.host("a"), "lan", "10.0.0.5")
        with self.assertRaises(NetError):
            self.inet.connect(self.inet.host("b"), "lan", "10.0.0.5")

    def test_duplicate_node_and_segment_names_rejected(self):
        self.inet.host("a")
        with self.assertRaises(NetError):
            self.inet.router("a")
        with self.assertRaises(NetError):
            self.inet.segment("lan", "10.9.0.0/24")

    def test_ipv6_segment_rejected(self):
        with self.assertRaises(NetError):
            self.inet.segment("v6", "2001:db8::/64")

    def test_host_bits_in_cidr_rejected(self):
        with self.assertRaises(ValueError):
            self.inet.segment("bad", "10.5.0.1/24")


class RoutingTests(SimCase):
    def test_connected_route_beats_default(self):
        lab = make_lab()
        r = lab.a.lookup("10.0.1.1")
        self.assertIsNone(r.via)

    def test_longest_prefix_wins(self):
        lab = make_lab()
        lab.r1.add_route("10.0.2.0/25", via="10.0.3.2", metric=50)
        self.assertEqual(lab.r1.lookup("10.0.2.10").network, ipaddress.ip_network("10.0.2.0/25"))
        self.assertEqual(lab.r1.lookup("10.0.2.200").network, ipaddress.ip_network("10.0.2.0/24"))

    def test_lower_metric_wins_between_equal_prefixes(self):
        lab = make_lab()
        lab.r1.routes = []
        lab.r1.add_route("10.0.2.0/24", via="10.0.3.2", metric=9)
        lab.r1.add_route("10.0.2.0/24", via="10.0.3.2", metric=3)
        self.assertEqual(lab.r1.lookup("10.0.2.10").metric, 3)

    def test_no_route_returns_none(self):
        lab = make_lab()
        self.assertIsNone(lab.r1.lookup("172.16.0.1"))

    def test_add_route_rejects_unreachable_next_hop(self):
        lab = make_lab()
        with self.assertRaises(NetError):
            lab.r1.add_route("172.16.0.0/16", via="192.168.9.9")

    def test_add_route_directly_connected_needs_attachment(self):
        lab = make_lab()
        with self.assertRaises(NetError):
            lab.r1.add_route("172.16.0.0/16")

    def test_converge_installs_routes_both_ways(self):
        lab = make_lab()
        self.assertEqual(lab.r1.lookup("10.0.2.10").via, "10.0.3.2")
        self.assertEqual(lab.r2.lookup("10.0.1.10").via, "10.0.3.1")

    def test_hosts_get_lowest_addressed_router_as_gateway(self):
        lab = make_lab()
        self.assertEqual(lab.a.gateway, "10.0.1.1")
        self.assertEqual(lab.b.gateway, "10.0.2.1")

    def test_manual_gateway_is_not_overwritten(self):
        lab = make_lab()
        lab.a.auto_gateway = False
        lab.a.gateway = "9.9.9.9"
        lab.inet.converge()
        self.assertEqual(lab.a.gateway, "9.9.9.9")

    def test_converge_is_idempotent(self):
        lab = make_lab()
        n = len(lab.r1.routes)
        lab.inet.converge()
        lab.inet.converge()
        self.assertEqual(len(lab.r1.routes), n)

    def test_unadvertised_segment_is_not_routed(self):
        lab = make_lab()
        lab.s2.advertise = False
        lab.inet.converge()
        self.assertIsNone(lab.r1.lookup("10.0.2.10"))

    def test_down_segment_is_routed_around_or_dropped(self):
        lab = make_lab()
        lab.s3.up = False
        lab.inet.converge()
        self.assertIsNone(lab.r1.lookup("10.0.2.10"))
        lab.s3.up = True
        lab.inet.converge()
        self.assertIsNotNone(lab.r1.lookup("10.0.2.10"))

    def test_cheapest_path_by_latency(self):
        inet = Internet()
        a, b = inet.host("a"), inet.host("b")
        r1, r2, r3 = inet.router("r1"), inet.router("r2"), inet.router("r3")
        sa = inet.segment("sa", "10.1.0.0/24", latency=1)
        sb = inet.segment("sb", "10.2.0.0/24", latency=1)
        fast1, fast2 = inet.segment("f1", "10.9.1.0/30", latency=2), inet.segment("f2", "10.9.2.0/30", latency=2)
        slow = inet.segment("slow", "10.9.3.0/30", latency=50)
        inet.connect(a, sa, "10.1.0.10"); inet.connect(r1, sa, "10.1.0.1"); inet.connect(b, sb, "10.2.0.10"); inet.connect(r3, sb, "10.2.0.1")
        inet.connect(r1, fast1, "10.9.1.1"); inet.connect(r2, fast1, "10.9.1.2"); inet.connect(r2, fast2, "10.9.2.1"); inet.connect(r3, fast2, "10.9.2.2")
        inet.connect(r1, slow, "10.9.3.1"); inet.connect(r3, slow, "10.9.3.2")
        inet.converge()
        self.assertEqual(r1.lookup("10.2.0.10").via, "10.9.1.2")  # two fast hops beat one slow hop
        slow.latency = 1
        inet.converge()
        self.assertEqual(r1.lookup("10.2.0.10").via, "10.9.3.2")

    def test_down_router_is_not_used(self):
        lab = make_lab()
        lab.r2.up = False
        lab.inet.converge()
        self.assertIsNone(lab.r1.lookup("10.0.2.10"))


class IcmpTests(SimCase):
    def test_ping_round_trip_time_matches_the_links(self):
        lab = make_lab()
        r = lab.inet.wait(lab.a.ping("10.0.2.10"))
        self.assertEqual(r.rtt, 2 * (3 + 2 + 5))
        self.assertEqual(r.ttl, 62)
        self.assertEqual(r.src, "10.0.2.10")

    def test_ping_own_address(self):
        lab = make_lab()
        r = lab.inet.wait(lab.a.ping("10.0.1.10"))
        self.assertEqual(r.src, "10.0.1.10")

    def test_ping_a_router_interface(self):
        lab = make_lab()
        self.assertEqual(lab.inet.wait(lab.a.ping("10.0.3.2")).src, "10.0.3.2")

    def test_ping_without_a_route_fails_at_once(self):
        lab = make_lab()
        lab.a.routes = []
        lab.a.auto_gateway = False
        with self.assertRaises(NoRoute):
            lab.inet.wait(lab.a.ping("172.16.0.1"))

    def test_ping_timeout_when_link_is_a_black_hole(self):
        lab = make_lab()
        lab.s3.loss = 1.0
        with self.assertRaises(PingTimeout):
            lab.inet.wait(lab.a.ping("10.0.2.10", timeout=500))

    def test_ping_to_unrouted_network_gets_net_unreachable(self):
        lab = make_lab()
        lab.a.add_route("172.16.0.0/16", via="10.0.1.1")
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.ping("172.16.0.1"))
        self.assertEqual(cm.exception.kind, "net-unreachable")
        self.assertEqual(cm.exception.source, "10.0.1.1")

    def test_ttl_expiry_reports_the_router_that_dropped_it(self):
        lab = make_lab()
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.ping("10.0.2.10", ttl=2))
        self.assertEqual((cm.exception.kind, cm.exception.source), ("time-exceeded", "10.0.3.2"))
        self.assertEqual(lab.r2.stats["ttl_expired"] + lab.r1.stats["ttl_expired"], 1)

    def test_traceroute_lists_each_router(self):
        lab = make_lab()
        hops = lab.inet.wait(lab.a.traceroute("10.0.2.10"))
        self.assertEqual([h.ip for h in hops], ["10.0.1.1", "10.0.3.2", "10.0.2.10"])
        self.assertEqual([h.reached for h in hops], [False, False, True])
        self.assertTrue(all(h.rtt > 0 for h in hops))

    def test_traceroute_shows_stars_for_a_silent_hop(self):
        lab = make_lab()
        lab.s3.loss = 1.0
        hops = lab.inet.wait(lab.a.traceroute("10.0.2.10", max_hops=4, timeout=200))
        self.assertEqual([h.ip for h in hops], ["10.0.1.1", None, None, None])

    def test_traceroute_without_route(self):
        lab = make_lab()
        lab.a.routes = []
        with self.assertRaises(NoRoute):
            lab.inet.wait(lab.a.traceroute("172.16.0.1"))

    def test_host_unreachable_when_nobody_has_that_address(self):
        lab = make_lab()
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.ping("10.0.2.77"))
        self.assertEqual(cm.exception.kind, "host-unreachable")

    def test_no_icmp_error_about_an_icmp_error(self):
        lab = make_lab()
        before = len(lab.inet.trace)
        err = Packet("10.0.1.10", "172.16.0.1", "icmp", icmp="time-exceeded", ttl=1)
        lab.r1.receive(err, lab.r1.interfaces[0])
        lab.inet.settle(100)
        self.assertEqual(len(lab.inet.trace), before)

    def test_mtu_exceeded_sends_frag_needed(self):
        lab = make_lab()
        lab.s3.mtu = 200
        got = []
        lab.a.icmp_waiters[("udp", 5000)] = got.append
        lab.a.udp_ports[5000] = lambda p: None
        lab.a.udp_send("10.0.2.10", 9, b"x" * 300, sport=5000)
        lab.inet.settle(100)
        self.assertEqual([g.icmp for g in got], ["frag-needed"])
        self.assertEqual(lab.s3.stats["mtu"], 1)
        self.assertEqual(lab.s1.stats["mtu"], 0)


class UdpTests(SimCase):
    def test_udp_delivery_and_reply(self):
        lab = make_lab()
        lab.b.udp_bind(7, lambda p: lab.b.udp_send(p.src, p.sport, p.payload.upper(), sport=7))
        got = lab.inet.wait(lab.a.udp_request("10.0.2.10", 7, b"hello"))
        self.assertEqual(got, b"HELLO")

    def test_closed_port_answers_port_unreachable(self):
        lab = make_lab()
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.udp_request("10.0.2.10", 99, b"hi"))
        self.assertEqual(cm.exception.kind, "port-unreachable")
        self.assertEqual(lab.b.stats["port_unreach"], 1)

    def test_request_retries_then_times_out(self):
        lab = make_lab()
        lab.s3.loss = 1.0
        with self.assertRaises(SimTimeout):
            lab.inet.wait(lab.a.udp_request("10.0.2.10", 7, b"x", timeout=100, retries=2))
        self.assertEqual(lab.a.stats["udp_tx"], 3)

    def test_request_ignores_replies_that_fail_accept(self):
        lab = make_lab()
        lab.b.udp_bind(7, lambda p: (lab.b.udp_send(p.src, p.sport, b"junk", sport=7), lab.b.udp_send(p.src, p.sport, b"good", sport=7)))
        got = lab.inet.wait(lab.a.udp_request("10.0.2.10", 7, b"x", accept=lambda b: b == b"good"))
        self.assertEqual(got, b"good")

    def test_double_bind_rejected_and_unbind_frees_port(self):
        lab = make_lab()
        lab.a.udp_bind(53, lambda p: None)
        with self.assertRaises(NetError):
            lab.a.udp_bind(53, lambda p: None)
        lab.a.udp_unbind(53)
        lab.a.udp_bind(53, lambda p: None)

    def test_ephemeral_ports_are_unique_and_skip_used_ones(self):
        lab = make_lab()
        lab.a.udp_ports[49152] = lambda p: None
        ports = {lab.a.ephemeral_port() for _ in range(20)}
        self.assertEqual(len(ports), 20)
        self.assertNotIn(49152, ports)

    def test_udp_request_cleans_up_its_port(self):
        lab = make_lab()
        lab.b.udp_bind(7, lambda p: lab.b.udp_send(p.src, p.sport, b"k", sport=7))
        lab.inet.wait(lab.a.udp_request("10.0.2.10", 7, b"x"))
        self.assertEqual(lab.a.udp_ports, {})
        self.assertEqual(lab.a.icmp_waiters, {})


class LossAndDeterminismTests(SimCase):
    def test_loss_is_seeded(self):
        def lost(seed):
            lab = make_lab(seed=seed, loss=0.3)
            for _ in range(100):
                lab.a.udp_send("10.0.1.1", 9, b"x")
            lab.inet.settle(100)
            return lab.s1.stats["lost"]

        self.assertEqual(lost(1), lost(1))
        self.assertNotEqual(lost(1), lost(2))
        self.assertTrue(10 < lost(1) < 60)

    def test_zero_loss_drops_nothing(self):
        lab = make_lab()
        for _ in range(50):
            lab.a.udp_send("10.0.1.1", 9, b"x")
        lab.inet.settle(100)
        self.assertEqual(lab.s1.stats["lost"], 0)

    def test_jitter_stays_within_bounds(self):
        lab = make_lab(jitter=4, latency=(10, 10, 10))
        times = []
        lab.b.udp_bind(7, lambda p: times.append(lab.inet.clock.now))
        for i in range(30):
            lab.inet.clock.schedule(i * 1000, lab.a.udp_send, "10.0.2.10", 7, b"x")
        lab.inet.settle(40_000)
        deltas = {t % 1000 for t in times}
        self.assertTrue(all(30 <= d <= 42 for d in deltas), deltas)
        self.assertGreater(len(deltas), 1)

    def test_same_seed_same_trace_digest(self):
        def digest(seed):
            lab = make_lab(seed=seed, loss=0.1, jitter=3)
            lab.b.udp_bind(7, lambda p: None)
            for _ in range(40):
                lab.a.udp_send("10.0.2.10", 7, b"x")
            lab.inet.settle(1000)
            return lab.inet.trace_digest()

        self.assertEqual(digest(4), digest(4))
        self.assertNotEqual(digest(4), digest(5))

    def test_trace_digest_does_not_depend_on_the_hash_seed(self):
        import os
        import subprocess
        import sys

        code = "from internet_system.world import build_world; w = build_world(seed=3, loss=0.02); w.run('echo a then remember b'); print(w.inet.trace_digest())"
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        outs = {subprocess.run([sys.executable, "-c", code], cwd=root, env={**os.environ, "PYTHONHASHSEED": s}, capture_output=True,
                               text=True).stdout.strip() for s in ("0", "1", "4242")}
        self.assertEqual(len(outs), 1)
        self.assertEqual(len(next(iter(outs))), 64)

    def test_trace_records_drops_with_reason(self):
        lab = make_lab()
        lab.s1.up = False
        lab.a.udp_send("10.0.2.10", 7, b"x")
        events = [e[1] for e in lab.inet.trace]
        self.assertEqual(events, ["drop:down"])

    def test_format_trace_and_predicate(self):
        lab = make_lab()
        lab.b.udp_bind(7, lambda p: None)
        lab.a.udp_send("10.0.2.10", 7, b"x")
        lab.inet.settle(100)
        text = lab.inet.format_trace(lambda p: p.proto == "udp")
        self.assertEqual(len(text.splitlines()), 3)
        self.assertIn("udp 10.0.1.10", text)
        self.assertEqual(lab.inet.format_trace(limit=1).count("\n"), 0)

    def test_tracing_can_be_switched_off(self):
        lab = make_lab()
        lab.inet.tracing = False
        lab.a.udp_send("10.0.2.10", 7, b"x")
        lab.inet.settle(100)
        self.assertEqual(lab.inet.trace, [])

    def test_taps_see_every_event(self):
        lab = make_lab()
        seen = []
        lab.inet.taps.append(lambda ev, seg, a, b, p: seen.append(ev))
        lab.b.udp_bind(7, lambda p: None)
        lab.a.udp_send("10.0.2.10", 7, b"x")
        lab.inet.settle(100)
        self.assertEqual(seen.count("tx"), 3)


class AclTests(SimCase):
    def test_first_matching_rule_wins(self):
        lab = make_lab()
        lab.r2.acl = [AclRule("permit", src="10.0.1.10/32"), AclRule("deny", dst="10.0.2.0/24"), AclRule("permit")]
        lab.b.udp_bind(7, lambda p: None)
        lab.a.udp_send("10.0.2.10", 7, b"x")
        lab.inet.settle(200)
        self.assertEqual((lab.b.stats["udp_rx"], lab.r2.stats["acl_denied"]), (1, 0))

    def test_deny_sends_admin_prohibited_to_the_sender(self):
        lab = make_lab()
        lab.r2.acl = [AclRule("deny", dst="10.0.2.0/24", proto="udp")]
        with self.assertRaises(IcmpError) as cm:
            lab.inet.wait(lab.a.udp_request("10.0.2.10", 7, b"x"))
        self.assertEqual((cm.exception.kind, cm.exception.source), (ADMIN_PROHIBITED, "10.0.3.2"))
        self.assertEqual(lab.r2.stats["acl_denied"], 1)

    def test_default_is_permit(self):
        lab = make_lab()
        lab.r2.acl = [AclRule("deny", dport=1234)]
        self.assertEqual(lab.inet.wait(lab.a.ping("10.0.2.10")).src, "10.0.2.10")

    def test_acl_only_filters_transit_traffic(self):
        lab = make_lab()
        lab.r2.acl = [AclRule("deny")]
        self.assertEqual(lab.inet.wait(lab.a.ping("10.0.3.2")).src, "10.0.3.2")  # addressed to the router itself


class NatTests(SimCase):
    def setUp(self):
        super().setUp()
        inet = Internet()
        self.inet = inet
        self.lan = inet.segment("lan", "192.168.0.0/24", advertise=False)
        self.wan = inet.segment("wan", "203.0.113.0/24")
        self.pc, self.srv, self.gw = inet.host("pc"), inet.host("srv"), inet.router("gw")
        self.pc2 = inet.host("pc2")
        inet.connect(self.pc, self.lan, "192.168.0.10"); inet.connect(self.pc2, self.lan, "192.168.0.11")
        inet.connect(self.gw, self.lan, "192.168.0.1"); inet.connect(self.gw, self.wan, "203.0.113.2"); inet.connect(self.srv, self.wan, "203.0.113.9")
        self.nat = self.gw.enable_nat("203.0.113.2")
        inet.converge()
        self.srv.auto_gateway = False
        self.srv.gateway = "203.0.113.2"
        self.srv.add_route("192.168.0.0/24", via="203.0.113.2")  # a misconfigured server that tries to reach inside

    def test_outbound_source_is_rewritten(self):
        seen = []
        self.srv.udp_bind(7, lambda p: seen.append((p.src, p.sport)))
        self.pc.udp_send("203.0.113.9", 7, b"x", sport=5555)
        self.inet.settle(100)
        self.assertEqual(seen[0][0], "203.0.113.2")
        self.assertNotEqual(seen[0][1], 5555)

    def test_reply_is_translated_back(self):
        self.srv.udp_bind(7, lambda p: self.srv.udp_send(p.src, p.sport, b"pong", sport=7))
        self.assertEqual(self.inet.wait(self.pc.udp_request("203.0.113.9", 7, b"ping")), b"pong")

    def test_two_inside_hosts_get_distinct_mappings(self):
        seen = []
        self.srv.udp_bind(7, lambda p: seen.append(p.sport))
        self.pc.udp_send("203.0.113.9", 7, b"x", sport=5555)
        self.pc2.udp_send("203.0.113.9", 7, b"x", sport=5555)
        self.inet.settle(100)
        self.assertEqual(len(set(seen)), 2)

    def test_same_flow_reuses_its_mapping(self):
        seen = []
        self.srv.udp_bind(7, lambda p: seen.append(p.sport))
        for _ in range(3):
            self.pc.udp_send("203.0.113.9", 7, b"x", sport=5555)
        self.inet.settle(100)
        self.assertEqual(len(set(seen)), 1)

    def test_unsolicited_inbound_is_dropped(self):
        got = []
        self.pc.udp_bind(7, got.append)
        self.srv.udp_send("203.0.113.2", 7, b"knock")
        self.inet.settle(100)
        self.assertEqual(got, [])
        self.assertEqual(self.gw.stats["nat_miss"], 1)

    def test_inside_is_not_routable_from_outside(self):
        got = []
        self.pc.udp_bind(7, got.append)
        self.srv.udp_send("192.168.0.10", 7, b"direct")
        self.inet.settle(100)
        self.assertEqual(got, [])  # the gateway has no mapping, and the private network is not advertised

    def test_ping_through_nat(self):
        self.assertEqual(self.inet.wait(self.pc.ping("203.0.113.9")).src, "203.0.113.9")

    def test_icmp_errors_are_translated_for_traceroute(self):
        hops = self.inet.wait(self.pc.traceroute("203.0.113.9"))
        self.assertEqual([h.ip for h in hops], ["192.168.0.1", "203.0.113.9"])

    def test_tcp_through_nat(self):
        got = bytearray()
        self.srv.tcp.listen(80, lambda c: setattr(c, "on_data", lambda d: (got.extend(d), c.send(d.upper()))))
        conn = self.inet.wait(self.pc.tcp.connect_future("203.0.113.9", 80))
        echoed = bytearray()
        conn.on_data = echoed.extend
        conn.send(b"abc")
        self.inet.settle(500)
        self.assertEqual((bytes(got), bytes(echoed)), (b"abc", b"ABC"))

    def test_mapping_table_contents(self):
        self.pc.udp_send("203.0.113.9", 7, b"x", sport=5555)
        self.inet.settle(100)
        self.assertEqual(list(self.nat.out), [("udp", "192.168.0.10", 5555)])
        self.assertEqual(list(self.nat.back.values()), [("192.168.0.10", 5555)])


if __name__ == "__main__":
    unittest.main()
