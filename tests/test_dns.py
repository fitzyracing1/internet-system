import unittest

from internet_system.dns import (DnsError, DnsFormatError, DnsMessage, DnsServer, RR, Resolver, StubResolver, Zone, in_zone,
                                 make_rr, norm, parse_zone)
from internet_system.net import Internet
from .helpers import SimCase
from internet_system.world import build_world

ROOT = "10.9.0.1"


def dns_lab(seed=1, loss=0.0):
    """client -- r -- {root, tld, auth, resolver}: a tiny three-tier DNS."""
    inet = Internet(seed)
    seg = inet.segment("s", "10.9.0.0/24", latency=2, loss=loss)
    r = inet.router("r")
    inet.connect(r, seg, "10.9.0.254")
    hosts = {}
    for name, ip in (("root", "10.9.0.1"), ("tld", "10.9.0.2"), ("auth", "10.9.0.3"), ("res", "10.9.0.53"), ("client", "10.9.0.100")):
        hosts[name] = inet.host(name)
        inet.connect(hosts[name], seg, ip)
    inet.converge()
    root = DnsServer(hosts["root"], [Zone("", parse_zone("net. 3600 NS a.nic.net.\na.nic.net. 3600 A 10.9.0.2\norg. 3600 NS b.nic.org.\n"))])
    tld = DnsServer(hosts["tld"], [Zone("net", parse_zone("$ORIGIN net.\nexample 3600 NS ns.example.net.\nns.example 3600 A 10.9.0.3\n"))])
    auth = DnsServer(hosts["auth"], [Zone("example.net", parse_zone("""
$ORIGIN example.net.
$TTL 60
@     NS    ns
ns    A     10.9.0.3
www   A     192.0.2.10
mail  A     192.0.2.20
alias CNAME www
alias2 CNAME alias
loop1 CNAME loop2
loop2 CNAME loop1
out   CNAME www.other.org.
txt   TXT   "hello world"
@     MX    10 mail
long  7200 A 192.0.2.30
sub.deep A 192.0.2.40
"""))])
    resolver = Resolver(hosts["res"], [ROOT])
    stub = StubResolver(hosts["client"], "10.9.0.53")
    return inet, hosts, root, tld, auth, resolver, stub


class ZoneFileTests(unittest.TestCase):
    def test_origin_relative_names_and_ttl(self):
        rrs = parse_zone("$ORIGIN example.org.\n$TTL 120\nwww A 1.2.3.4\n@ 30 A 1.2.3.5\n")
        self.assertEqual([(r.name, r.ttl, r.data) for r in rrs], [("www.example.org", 120, "1.2.3.4"), ("example.org", 30, "1.2.3.5")])

    def test_absolute_names_keep_the_dot_semantics(self):
        rrs = parse_zone("$ORIGIN a.org.\nhost.b.net. A 1.1.1.1\nrel.b A 2.2.2.2\n")
        self.assertEqual([r.name for r in rrs], ["host.b.net", "rel.b.a.org"])

    def test_blank_owner_repeats_the_previous_name(self):
        rrs = parse_zone("$ORIGIN x.org.\nwww A 1.1.1.1\n    A 2.2.2.2\n")
        self.assertEqual([r.name for r in rrs], ["www.x.org", "www.x.org"])

    def test_comments_and_blank_lines(self):
        rrs = parse_zone("; comment\n\n$ORIGIN x.org.\nwww A 1.1.1.1 ; trailing\n")
        self.assertEqual(len(rrs), 1)

    def test_txt_keeps_spaces_and_semicolons_in_quotes(self):
        rrs = parse_zone('$ORIGIN x.org.\nt TXT "a b; c"\n')
        self.assertEqual(rrs[0].data, "a b; c")

    def test_mx_and_ns_targets_become_absolute(self):
        rrs = parse_zone("$ORIGIN x.org.\n@ NS ns1\n@ MX 10 mail\n")
        self.assertEqual([r.data for r in rrs], ["ns1.x.org", "10 mail.x.org"])

    def test_in_class_is_accepted(self):
        self.assertEqual(parse_zone("$ORIGIN x.org.\nwww 99 IN A 1.1.1.1\n")[0].ttl, 99)

    def test_bad_lines_are_rejected(self):
        for bad in ("$ORIGIN x.org.\nwww\n", "$ORIGIN x.org.\nwww A 999.1.1.1\n", "$ORIGIN x.org.\nwww BOGUS 1\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_zone(bad)

    def test_make_rr_validation(self):
        self.assertEqual(make_rr("WWW.X.org.", "a", 5, "1.2.3.4"), RR("www.x.org", "A", 5, "1.2.3.4"))
        with self.assertRaises(ValueError):
            make_rr("x", "A", -1, "1.2.3.4")
        with self.assertRaises(ValueError):
            make_rr("x", "AAAA", 1, "::1")

    def test_norm_and_in_zone(self):
        self.assertEqual(norm(" WWW.Example.COM. "), "www.example.com")
        self.assertTrue(in_zone("a.b.com", "b.com") and in_zone("b.com", "b.com") and in_zone("x", ""))
        self.assertFalse(in_zone("ab.com", "b.com"))

    def test_zone_rejects_foreign_records(self):
        with self.assertRaises(ValueError):
            Zone("a.org", [make_rr("x.b.org", "A", 1, "1.1.1.1")])


class MessageTests(unittest.TestCase):
    def test_round_trip(self):
        m = DnsMessage(id=7, qname="a.b.c", qtype="A", qr=True, rd=True, aa=True, rcode="NXDOMAIN",
                       answers=[make_rr("a.b.c", "A", 5, "1.2.3.4")], authority=[make_rr("b.c", "NS", 9, "ns.b.c")])
        self.assertEqual(DnsMessage.from_bytes(m.to_bytes()), m)

    def test_encoding_is_canonical(self):
        a = DnsMessage(id=1, qname="x.org").to_bytes()
        self.assertEqual(a, DnsMessage(id=1, qname="x.org").to_bytes())

    def test_malformed_bytes_raise_format_error(self):
        for bad in (b"", b"not json", b"[]", b'{"id":1}', b'{"id":"x","q":["a","A"],"qr":0,"rd":0,"rcode":"NOERROR","an":[],"ns":[],"ar":[]}',
                    b'{"id":1,"q":["a","BOGUS"],"qr":0,"rd":0,"rcode":"NOERROR","an":[],"ns":[],"ar":[]}',
                    b'{"id":1,"q":["a","A"],"qr":0,"rd":0,"rcode":"NOERROR","an":[[1]],"ns":[],"ar":[]}', b"\xff\xfe"):
            with self.subTest(bad=bad), self.assertRaises(DnsFormatError):
                DnsMessage.from_bytes(bad)


class AuthoritativeTests(SimCase):
    def setUp(self):
        super().setUp()
        self.inet, self.h, self.root, self.tld, self.auth, self.res, self.stub = dns_lab()

    def ask(self, server, name, qtype="A"):
        return server.answer(DnsMessage(id=1, qname=name, qtype=qtype))

    def test_answer_for_existing_name(self):
        r = self.ask(self.auth, "www.example.net")
        self.assertEqual((r.rcode, r.aa, [a.data for a in r.answers]), ("NOERROR", True, ["192.0.2.10"]))

    def test_nxdomain_for_missing_name(self):
        r = self.ask(self.auth, "nope.example.net")
        self.assertEqual((r.rcode, r.aa, r.answers), ("NXDOMAIN", True, []))

    def test_nodata_when_name_exists_without_that_type(self):
        r = self.ask(self.auth, "www.example.net", "TXT")
        self.assertEqual((r.rcode, r.answers), ("NOERROR", []))

    def test_empty_non_terminal_is_nodata_not_nxdomain(self):
        self.assertEqual(self.ask(self.auth, "deep.example.net").rcode, "NOERROR")

    def test_cname_is_chased_inside_the_zone(self):
        r = self.ask(self.auth, "alias2.example.net")
        self.assertEqual([(a.type, a.data) for a in r.answers], [("CNAME", "alias.example.net"), ("CNAME", "www.example.net"), ("A", "192.0.2.10")])

    def test_cname_loop_terminates(self):
        r = self.ask(self.auth, "loop1.example.net")
        self.assertLessEqual(len(r.answers), 12)

    def test_cname_query_returns_the_cname_itself(self):
        r = self.ask(self.auth, "alias.example.net", "CNAME")
        self.assertEqual([a.type for a in r.answers], ["CNAME"])

    def test_cname_out_of_zone_is_returned_for_the_resolver_to_chase(self):
        r = self.ask(self.auth, "out.example.net")
        self.assertEqual([(a.type, a.data) for a in r.answers], [("CNAME", "www.other.org")])

    def test_refused_outside_its_zones(self):
        self.assertEqual(self.ask(self.auth, "www.other.org").rcode, "REFUSED")

    def test_referral_with_glue_from_a_parent_zone(self):
        r = self.ask(self.tld, "www.example.net")
        self.assertEqual((r.rcode, r.aa, r.answers), ("NOERROR", False, []))
        self.assertEqual([a.data for a in r.authority], ["ns.example.net"])
        self.assertEqual([(a.name, a.data) for a in r.additional], [("ns.example.net", "10.9.0.3")])

    def test_root_refers_to_the_tld(self):
        r = self.ask(self.root, "www.example.net")
        self.assertEqual([a.data for a in r.authority], ["a.nic.net"])
        self.assertEqual([a.data for a in r.additional], ["10.9.0.2"])

    def test_mx_and_txt_records(self):
        self.assertEqual(self.ask(self.auth, "example.net", "MX").answers[0].data, "10 mail.example.net")
        self.assertEqual(self.ask(self.auth, "txt.example.net", "TXT").answers[0].data, "hello world")

    def test_any_returns_everything_at_the_name(self):
        r = self.ask(self.auth, "example.net", "ANY")
        self.assertEqual({a.type for a in r.answers}, {"NS", "MX"})

    def test_longest_zone_match_is_used(self):
        s = DnsServer(self.h["client"], [Zone("example.net", parse_zone("$ORIGIN example.net.\nx A 1.1.1.1\n")),
                                         Zone("sub.example.net", parse_zone("$ORIGIN sub.example.net.\nx A 2.2.2.2\n"))], port=5353)
        self.assertEqual(self.ask(s, "x.sub.example.net").answers[0].data, "2.2.2.2")

    def test_server_counts_and_logs_queries_over_the_wire(self):
        self.inet.wait(self.stub.query("www.example.net"))
        self.assertEqual(self.auth.stats["queries"] + self.root.stats["queries"], 2)
        self.assertIn(("www.example.net", "A"), self.auth.log)

    def test_garbage_datagram_gets_formerr_and_server_survives(self):
        raw = self.inet.wait(self.h["client"].udp_request("10.9.0.3", 53, b"garbage"))
        self.assertEqual(DnsMessage.from_bytes(raw).rcode, "FORMERR")
        self.assertEqual(self.auth.stats["formerr"], 1)
        self.assertEqual(self.inet.wait(self.stub.query("www.example.net")).rcode, "NOERROR")

    def test_responses_are_not_answered(self):
        resp = DnsMessage(id=1, qname="www.example.net", qr=True).to_bytes()
        self.h["client"].udp_send("10.9.0.3", 53, resp, sport=4000)
        self.inet.settle(100)
        self.assertEqual(self.auth.stats["queries"], 0)


class ResolverTests(SimCase):
    def setUp(self):
        super().setUp()
        self.inet, self.h, self.root, self.tld, self.auth, self.res, self.stub = dns_lab()

    def lookup(self, name, qtype="A"):
        return self.inet.wait(self.stub.query(name, qtype))

    def test_iterative_resolution_walks_all_three_tiers(self):
        m = self.lookup("www.example.net")
        self.assertEqual([a.data for a in m.answers], ["192.0.2.10"])
        self.assertEqual((self.root.stats["queries"], self.tld.stats["queries"], self.auth.stats["queries"]), (1, 1, 1))
        self.assertEqual(self.res.stats["upstream_queries"], 3)
        self.assertTrue(m.ra)

    def test_second_lookup_is_a_cache_hit(self):
        self.lookup("www.example.net")
        self.lookup("www.example.net")
        self.assertEqual((self.res.stats["upstream_queries"], self.res.stats["cache_hits"]), (3, 1))

    def test_delegation_is_cached_for_other_names_in_the_zone(self):
        self.lookup("www.example.net")
        self.lookup("mail.example.net")
        self.assertEqual(self.res.stats["upstream_queries"], 4)
        self.assertEqual(self.root.stats["queries"], 1)

    def test_cache_expires_with_the_ttl(self):
        self.lookup("www.example.net")
        self.inet.clock.run_for(59_000)
        self.lookup("www.example.net")
        self.assertEqual(self.res.stats["upstream_queries"], 3)
        self.inet.clock.run_for(2_000)
        self.lookup("www.example.net")
        self.assertGreater(self.res.stats["upstream_queries"], 3)

    def test_cached_answers_report_the_remaining_ttl(self):
        self.lookup("long.example.net")
        self.inet.clock.run_for(100_000)
        m = self.lookup("long.example.net")
        self.assertLessEqual(m.answers[0].ttl, 7100)
        self.assertGreater(m.answers[0].ttl, 7000)

    def test_flush_forgets_everything(self):
        self.lookup("www.example.net")
        self.res.flush()
        self.lookup("www.example.net")
        self.assertEqual(self.res.stats["upstream_queries"], 6)

    def test_nxdomain_and_negative_cache(self):
        self.assertEqual(self.lookup("zzz.example.net").rcode, "NXDOMAIN")
        n = self.res.stats["upstream_queries"]
        self.assertEqual(self.lookup("zzz.example.net").rcode, "NXDOMAIN")
        self.assertEqual(self.res.stats["upstream_queries"], n)
        self.inet.clock.run_for(31_000)
        self.lookup("zzz.example.net")
        self.assertGreater(self.res.stats["upstream_queries"], n)

    def test_nodata_is_cached_too(self):
        m = self.lookup("www.example.net", "TXT")
        self.assertEqual((m.rcode, m.answers), ("NOERROR", []))
        n = self.res.stats["upstream_queries"]
        self.lookup("www.example.net", "TXT")
        self.assertEqual(self.res.stats["upstream_queries"], n)

    def test_cname_chain(self):
        m = self.lookup("alias2.example.net")
        self.assertEqual([a.type for a in m.answers], ["CNAME", "CNAME", "A"])

    def test_cname_loop_is_servfail_not_a_hang(self):
        self.assertEqual(self.lookup("loop1.example.net").rcode, "SERVFAIL")
        self.assertEqual(self.res.stats["servfail"], 1)

    def test_unknown_tld_is_nxdomain_or_nodata_but_never_a_hang(self):
        m = self.lookup("host.nowhere")
        self.assertIn(m.rcode, ("NXDOMAIN", "NOERROR", "SERVFAIL"))

    def test_delegation_to_a_dead_tld_server_is_servfail(self):
        self.h["tld"].up = False
        self.assertEqual(self.lookup("www.example.net").rcode, "SERVFAIL")

    def test_root_unreachable_is_servfail(self):
        self.h["root"].up = False
        self.assertEqual(self.lookup("www.example.net").rcode, "SERVFAIL")

    def test_out_of_zone_cname_without_a_server_fails_cleanly(self):
        self.assertEqual(self.lookup("out.example.net").rcode, "SERVFAIL")

    def test_garbage_to_the_resolver_gets_formerr(self):
        raw = self.inet.wait(self.h["client"].udp_request("10.9.0.53", 53, b"\x00junk"))
        self.assertEqual(DnsMessage.from_bytes(raw).rcode, "FORMERR")

    def test_retries_recover_from_a_lossy_network(self):
        for seed in (1, 2, 3, 4, 5):
            with self.subTest(seed=seed):
                inet, h, *_rest, res, stub = dns_lab(seed=seed, loss=0.15)
                m = inet.wait(stub.query("www.example.net"))
                self.assertEqual([a.data for a in m.answers], ["192.0.2.10"])

    def test_concurrent_queries_do_not_cross_answers(self):
        futs = [self.stub.query(n) for n in ("www.example.net", "mail.example.net", "long.example.net", "zzz.example.net")]
        self.inet.clock.run_until(lambda: all(f.done for f in futs))
        got = [(f.result().qname, [a.data for a in f.result().answers], f.result().rcode) for f in futs]
        self.assertEqual(got, [("www.example.net", ["192.0.2.10"], "NOERROR"), ("mail.example.net", ["192.0.2.20"], "NOERROR"),
                               ("long.example.net", ["192.0.2.30"], "NOERROR"), ("zzz.example.net", [], "NXDOMAIN")])


class StubTests(SimCase):
    def setUp(self):
        super().setUp()
        self.inet, self.h, self.root, self.tld, self.auth, self.res, self.stub = dns_lab()

    def test_resolve_returns_an_ip(self):
        self.assertEqual(self.inet.wait(self.stub.resolve("WWW.Example.NET.")), "192.0.2.10")

    def test_ip_literals_pass_through_without_traffic(self):
        self.assertEqual(self.inet.wait(self.stub.resolve("192.0.2.77")), "192.0.2.77")
        self.assertEqual(self.stub.stats["queries"], 0)

    def test_hosts_table_wins(self):
        self.stub.hosts["www.example.net"] = "9.9.9.9"
        self.assertEqual(self.inet.wait(self.stub.resolve("www.example.net")), "9.9.9.9")
        self.assertEqual(self.stub.stats["queries"], 0)

    def test_stub_cache_honours_ttl(self):
        self.inet.wait(self.stub.resolve("www.example.net"))
        self.inet.wait(self.stub.resolve("www.example.net"))
        self.assertEqual((self.stub.stats["queries"], self.stub.stats["cache_hits"]), (1, 1))
        self.inet.clock.run_for(61_000)
        self.inet.wait(self.stub.resolve("www.example.net"))
        self.assertEqual(self.stub.stats["queries"], 2)

    def test_nxdomain_raises_dns_error(self):
        with self.assertRaises(DnsError) as cm:
            self.inet.wait(self.stub.resolve("zzz.example.net"))
        self.assertEqual(cm.exception.rcode, "NXDOMAIN")

    def test_nodata_raises_dns_error(self):
        with self.assertRaises(DnsError) as cm:
            self.inet.wait(self.stub.resolve("txt.example.net"))
        self.assertEqual(cm.exception.rcode, "NODATA")

    def test_dead_resolver_times_out_cleanly(self):
        self.h["res"].up = False
        with self.assertRaises(DnsError) as cm:
            self.inet.wait(self.stub.resolve("www.example.net"))
        self.assertIn(cm.exception.rcode, ("timeout", "unreachable"))

    def test_resolver_without_a_listener_is_unreachable(self):
        stub = StubResolver(self.h["auth"], "10.9.0.99")
        with self.assertRaises(DnsError):
            self.inet.wait(stub.resolve("www.example.net"))


class WorldDnsTests(SimCase):
    def test_glueless_delegation_resolves_through_the_name_server_name(self):
        w = build_world()
        self.assertEqual(w.inet.wait(w.laptop.resolve("www.shop.com")), "203.0.113.12")
        self.assertEqual(w.resolver.stats["upstream_queries"], 6)  # root, .com, root, .net, ns1.sys.net, then the answer
        self.assertEqual((w.dns_servers["root"].stats["queries"], w.dns_servers["tld"].stats["referrals"], w.dns_servers["auth"].stats["queries"]), (2, 2, 2))

    def test_service_names_resolve_to_their_hosts(self):
        w = build_world()
        got = {n: w.inet.wait(w.laptop.resolve(f"{n}.sys.net")) for n in ("bus", "planner", "memory", "io")}
        self.assertEqual(got, {"bus": "203.0.113.10", "planner": "203.0.113.11", "memory": "203.0.113.130", "io": "203.0.113.131"})


if __name__ == "__main__":
    unittest.main()
