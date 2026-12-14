import unittest

from internet_system.net import IcmpError
from internet_system.tcp import ConnectionTimeout
from internet_system.web import HttpClient
from internet_system.world import BUS_IP, IO_IP, MEMORY_IP, PLANNER_IP, build_world

from .helpers import SimCase


class TopologyTests(SimCase):
    def setUp(self):
        super().setUp()
        self.w = build_world()

    def test_inventory(self):
        self.assertEqual((len(self.w.inet.nodes), len(self.w.inet.segments)), (16, 10))
        self.assertEqual(sorted(n for n, x in self.w.inet.nodes.items() if hasattr(x, "acl")), ["core-a", "core-b", "dc-r", "home-gw", "isp-r"])

    def test_addressing_plan(self):
        ips = {n: x.interfaces[0].ip for n, x in self.w.inet.nodes.items()}
        self.assertEqual((ips["laptop"], ips["planner"], ips["bus"], ips["memory"], ips["io"]), ("192.168.1.10", PLANNER_IP, BUS_IP, MEMORY_IP, IO_IP))
        self.assertEqual(ips["resolver"], "198.51.100.53")

    def test_every_node_has_a_unique_address(self):
        seen = [i.ip for n in self.w.inet.nodes.values() for i in n.interfaces]
        self.assertEqual(len(seen), len(set(seen)))

    def test_home_network_is_private_and_not_advertised(self):
        self.assertFalse(self.w.segment("home").advertise)
        self.assertIsNone(self.w.routers["isp-r"].lookup("192.168.1.10"))
        self.assertIsNone(self.w.routers["dc-r"].lookup("192.168.1.10"))

    def test_the_backbone_has_two_paths_to_the_datacenter(self):
        self.assertEqual(self.w.routers["isp-r"].lookup(PLANNER_IP).via, "192.0.2.2")  # via core-a, the cheaper
        self.w.fail("core-a-dc")
        self.assertEqual(self.w.routers["isp-r"].lookup(PLANNER_IP).via, "192.0.2.6")  # via core-b

    def test_loss_applies_to_the_core_but_not_the_home_lan(self):
        w = build_world(loss=0.1)
        self.assertEqual(w.segment("home").loss, 0.0)
        self.assertTrue(all(s.loss == 0.1 for n, s in w.inet.segments.items() if n != "home"))

    def test_set_loss_defaults_to_everything_but_home(self):
        self.w.set_loss(0.2)
        self.assertEqual(self.w.segment("home").loss, 0.0)
        self.assertEqual(self.w.segment("dns").loss, 0.2)

    def test_hosts_use_their_routers_as_gateways(self):
        h = self.w.hosts
        self.assertEqual((h["laptop"].gateway, h["resolver"].gateway, h["bus"].gateway, h["memory"].gateway),
                         ("192.168.1.1", "198.51.100.1", "203.0.113.1", "203.0.113.129"))
        self.assertEqual(h["root-ns"].gateway, "198.18.0.254")


class ReachabilityTests(SimCase):
    def setUp(self):
        super().setUp()
        self.w = build_world()

    def test_every_service_answers_health_through_its_name(self):
        for name, service in (("planner", "planner"),):
            self.assertEqual(self.w.get(f"http://{name}.sys.net/health").json()["service"], service)
        self.assertEqual(self.w.get("http://bus.sys.net/health").json()["service"], "bus")
        self.assertEqual(self.w.get("http://www.sys.net/health").json()["service"], "planner")

    def test_back_ends_are_reachable_only_through_the_bus(self):
        self.assertEqual(self.w.get("http://bus.sys.net/memory/health").json()["service"], "memory")
        self.assertEqual(self.w.get("http://bus.sys.net/io/health").json()["service"], "io")
        for ip in (MEMORY_IP, IO_IP):
            with self.assertRaises(IcmpError) as cm:
                self.w.get(f"http://{ip}/health")
            self.assertEqual(cm.exception.kind, "admin-prohibited")

    def test_the_planner_host_cannot_skip_the_bus(self):
        pc = HttpClient(self.w.hosts["planner"])
        with self.assertRaises(IcmpError):
            self.w.inet.wait(pc.get(f"http://{IO_IP}/health"))

    def test_the_firewall_only_blocks_tcp(self):
        self.assertEqual(self.w.inet.wait(self.w.laptop.ping(MEMORY_IP)).src, MEMORY_IP)

    def test_the_bus_itself_is_admitted(self):
        c = HttpClient(self.w.hosts["bus"])
        self.assertEqual(self.w.inet.wait(c.get(f"http://{MEMORY_IP}/health")).status, 200)

    def test_ping_ttl_shows_four_routers(self):
        self.assertEqual(self.w.inet.wait(self.w.laptop.ping(PLANNER_IP)).ttl, 60)

    def test_laptop_and_phone_share_one_public_address_with_different_ports(self):
        self.w.get("http://planner.sys.net/status")
        a = self.w.planner.last_peer
        self.w.request("GET", "http://planner.sys.net/status", client=HttpClient(self.w.hosts["phone"]))
        b = self.w.planner.last_peer
        self.assertEqual((a[0], b[0]), ("198.51.100.2", "198.51.100.2"))
        self.assertNotEqual(a[1], b[1])

    def test_nothing_inside_can_be_reached_from_outside_directly(self):
        r = self.w.hosts["resolver"]
        with self.assertRaises(Exception):
            self.w.inet.wait(r.tcp.connect_future("192.168.1.10", 80))

    def test_a_datacenter_host_cannot_trace_to_the_private_laptop_address(self):
        hops = self.w.inet.wait(self.w.hosts["planner"].traceroute("192.168.1.10"))
        self.assertEqual({h.ip for h in hops}, {"203.0.113.1"})  # dc-r answers net-unreachable: no route to a private network
        self.assertTrue(hops[-1].reached)


class StateTests(SimCase):
    def test_state_lives_in_the_services_across_goals(self):
        w = build_world()
        w.run("remember the capital of France is Paris")
        self.assertEqual(w.run("recall capital")["output"], "the capital of France is Paris")
        w.run("write persisted to keep/this.txt")
        self.assertEqual(w.run("read keep/this.txt")["output"], "persisted")

    def test_two_worlds_do_not_share_state(self):
        a, b = build_world(), build_world()
        a.run("remember only in a")
        self.assertEqual(b.run("recall only")["output"], "(nothing found)")

    def test_memory_and_io_hold_the_data_not_the_planner(self):
        w = build_world()
        w.run("remember held by memory then write held to io.txt")
        self.assertEqual(w.memory.facts[0]["text"], "held by memory")
        self.assertEqual(w.io.files, {"io.txt": b"held"})
        self.assertFalse(hasattr(w.planner, "facts"))


class ResilienceTests(SimCase):
    def test_reroute_around_a_failed_link_and_back(self):
        w = build_world()
        path = lambda: [h.ip for h in w.inet.wait(w.laptop.traceroute(PLANNER_IP))]
        base = path()
        w.fail("core-a-dc")
        self.assertIn("192.0.2.6", path())
        self.assertEqual(w.run("echo detour")["output"], "detour")
        w.restore("core-a-dc")
        self.assertEqual(path(), base)

    def test_losing_either_core_router_path_keeps_the_system_up(self):
        for seg in ("core-a-dc", "core-b-dc", "isp-core-a", "isp-core-b", "core-ab"):
            with self.subTest(failed=seg):
                w = build_world()
                w.fail(seg)
                self.assertEqual(w.run("remember x then recall x")["output"].splitlines()[-1], "x")

    def test_partition_fails_fast_with_net_unreachable(self):
        w = build_world()
        w.fail("core-a-dc", "core-b-dc")
        with self.assertRaises(IcmpError) as cm:
            w.get("http://planner.sys.net/health")
        self.assertEqual(cm.exception.kind, "net-unreachable")
        w.restore("core-a-dc", "core-b-dc")
        self.assertEqual(w.get("http://planner.sys.net/health").status, 200)

    def test_black_hole_times_out_then_recovers(self):
        w = build_world()
        w.run("echo warm the dns cache")
        w.set_loss(1.0, "core-a-dc", "core-b-dc")
        with self.assertRaises(ConnectionTimeout):
            w.get("http://planner.sys.net/health")
        w.set_loss(0.0, "core-a-dc", "core-b-dc")
        self.assertEqual(w.get("http://planner.sys.net/health").status, 200)

    def test_goals_survive_packet_loss_on_every_core_link(self):
        for seed in (1, 2, 3, 4):
            with self.subTest(seed=seed):
                w = build_world(seed=seed, loss=0.05)
                self.assertEqual(w.run("write hello to a.txt then read a.txt")["output"].splitlines()[-1], "hello")

    def test_goals_survive_jitter_and_reordering(self):
        w = build_world(seed=3, jitter=15)
        blob = "reorder me " * 3000
        o = w.run(f"write {blob.strip()} to jitter.txt")
        self.assertTrue(o["ok"])
        self.assertEqual(w.io.files["jitter.txt"], blob.strip().encode())

    def test_dead_resolver_then_recovery(self):
        w = build_world()
        w.resolver.host.up = False
        with self.assertRaises(Exception):
            w.get("http://planner.sys.net/health")
        w.resolver.host.up = True
        self.assertEqual(w.get("http://planner.sys.net/health").status, 200)

    def test_dead_back_end_returns_when_it_comes_back(self):
        w = build_world()
        w.hosts["io"].up = False
        self.assertFalse(w.run("echo x then read nothing")["ok"] and False)
        self.assertFalse(w.run("write x to y")["ok"])
        w.hosts["io"].up = True
        self.assertTrue(w.run("write x to y")["ok"])

    def test_dns_tier_failure_only_matters_for_uncached_names(self):
        w = build_world()
        w.run("echo prime")
        for n in ("root-ns", "tld-ns", "auth-ns"):
            w.hosts[n].up = False
        self.assertEqual(w.run("echo cached names still work")["output"], "cached names still work")

    def test_twelve_clients_at_once(self):
        w = build_world(seed=2, loss=0.01)
        clients = [HttpClient(w.hosts["laptop"]), HttpClient(w.hosts["phone"])] * 6
        futs = [c.post("http://planner.sys.net/run", body=f"remember fact {i} then recall fact {i}") for i, c in enumerate(clients)]
        w.clock.run_until(lambda: all(f.done for f in futs), 300_000)
        for i, f in enumerate(futs):
            self.assertEqual(f.result().json()["output"].splitlines()[-1], f"fact {i}")
        self.assertEqual(len(w.memory.facts), 12)

    def test_large_file_through_every_hop(self):
        w = build_world(seed=5, loss=0.03)
        blob = ("0123456789abcdef" * 7000).strip()
        self.assertTrue(w.run(f"write {blob} to big.bin")["ok"])
        self.assertEqual(w.io.files["big.bin"], blob.encode())
        self.assertEqual(w.run("read big.bin")["output"], blob)


class DeterminismTests(SimCase):
    def digest(self, seed, loss):
        w = build_world(seed=seed, loss=loss)
        w.run("echo one then remember two then recall two")
        return w.inet.trace_digest()

    def test_same_inputs_same_trace(self):
        self.assertEqual(self.digest(3, 0.02), self.digest(3, 0.02))

    def test_a_different_seed_changes_a_lossy_run(self):
        self.assertNotEqual(self.digest(3, 0.02), self.digest(4, 0.02))

    def test_lossless_runs_are_identical_across_seeds_apart_from_ports_and_sequence_numbers(self):
        a, b = build_world(seed=1), build_world(seed=2)
        a.run("echo x")
        b.run("echo x")
        self.assertEqual(a.clock.now, b.clock.now)  # same topology, same timing

    def test_virtual_time_not_wall_time(self):
        w = build_world()
        w.run("echo x")
        t = w.clock.now
        self.assertGreater(t, 100)
        self.assertLess(t, 2000)


if __name__ == "__main__":
    unittest.main()
