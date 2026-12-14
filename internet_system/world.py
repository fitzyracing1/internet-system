"""Builds the standard simulated internet and the System on the Internet that runs on it.

    home LAN 192.168.1.0/24 (NAT) -- home-gw -- ISP 198.51.100.0/24 (resolver .53) -- isp-r
    isp-r -- core-a -- core-b (two redundant backbone paths) -- dc-r (datacenter router, firewall)
    dc-r -- front 203.0.113.0/25 (bus .10, planner .11, shop .12) and back 203.0.113.128/25 (memory .130, io .131)
    core-a -- dns 198.18.0.0/24 (root .1, tld .2, authoritative .3)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .dns import DnsServer, Resolver, StubResolver, Zone, parse_zone
from .net import AclRule, Host, Internet
from .services import (AuditHook, BusRoute, BusService, IoService, MemoryService, PlannerService, StaticSite)
from .web import HttpClient, Response

ROOT_IP, TLD_IP, AUTH_IP = "198.18.0.1", "198.18.0.2", "198.18.0.3"
RESOLVER_IP = "198.51.100.53"
PLANNER_IP, BUS_IP, SHOP_IP = "203.0.113.11", "203.0.113.10", "203.0.113.12"
MEMORY_IP, IO_IP = "203.0.113.130", "203.0.113.131"

ROOT_ZONE = """
net.          86400 NS a.nic.net.
a.nic.net.    86400 A  198.18.0.2
com.          86400 NS a.nic.com.
a.nic.com.    86400 A  198.18.0.2
"""
NET_ZONE = """
$ORIGIN net.
sys           86400 NS ns1.sys.net.
ns1.sys       86400 A  198.18.0.3
"""
COM_ZONE = """
$ORIGIN com.
shop          86400 NS ns1.sys.net.     ; delegated to a server outside .com (glueless)
"""
SYS_NET_ZONE = """
$ORIGIN sys.net.
$TTL 300
@             NS    ns1
ns1           A     198.18.0.3
bus           A     203.0.113.10
planner       A     203.0.113.11
memory        A     203.0.113.130
io            A     203.0.113.131
www           CNAME planner
agent         CNAME www            ; a two-link CNAME chain
_system       TXT   "system-on-the-internet v0.1"
"""
SHOP_ZONE = """
$ORIGIN shop.com.
$TTL 300
@             A     203.0.113.12
www           A     203.0.113.12
"""


@dataclass
class World:
    inet: Internet
    routers: dict
    hosts: dict
    resolver: Resolver
    dns_servers: dict
    planner: PlannerService
    bus: BusService
    memory: MemoryService
    io: IoService
    shop: StaticSite
    audit: AuditHook
    client: HttpClient

    @property
    def laptop(self) -> Host:
        return self.hosts["laptop"]

    @property
    def clock(self):
        return self.inet.clock

    def segment(self, name: str):
        return self.inet.segments[name]

    # -- driving ---------------------------------------------------------------------------------------------------
    def request(self, method: str, url: str, client: Optional[HttpClient] = None, **kw) -> Response:
        return self.inet.wait((client or self.client).request(method, url, **kw))

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def run(self, goal: str, url: str = "http://planner.sys.net/run") -> dict:
        r = self.request("POST", url, body=goal)
        return r.json()

    # -- failures --------------------------------------------------------------------------------------------------
    def fail(self, *segments: str) -> None:
        for s in segments:
            self.inet.segments[s].up = False
        self.inet.converge()

    def restore(self, *segments: str) -> None:
        for s in segments:
            self.inet.segments[s].up = True
        self.inet.converge()

    def set_loss(self, loss: float, *segments: str) -> None:
        for s in segments or [n for n in self.inet.segments if n not in ("home",)]:
            self.inet.segments[s].loss = loss


def build_world(seed: int = 1, loss: float = 0.0, jitter: int = 0) -> World:
    """The standard topology.  `loss` applies to the core and datacenter links (not the home LAN)."""
    inet = Internet(seed)
    L = dict(loss=loss, jitter=jitter)
    segs = {
        "home": inet.segment("home", "192.168.1.0/24", latency=1, advertise=False),
        "isp": inet.segment("isp", "198.51.100.0/24", latency=4, **L),
        "isp-core-a": inet.segment("isp-core-a", "192.0.2.0/30", latency=8, **L),
        "isp-core-b": inet.segment("isp-core-b", "192.0.2.4/30", latency=12, **L),
        "core-ab": inet.segment("core-ab", "192.0.2.8/30", latency=6, **L),
        "core-a-dc": inet.segment("core-a-dc", "192.0.2.12/30", latency=5, **L),
        "core-b-dc": inet.segment("core-b-dc", "192.0.2.16/30", latency=9, **L),
        "dns": inet.segment("dns", "198.18.0.0/24", latency=2, **L),
        "dc-front": inet.segment("dc-front", "203.0.113.0/25", latency=1, **L),
        "dc-back": inet.segment("dc-back", "203.0.113.128/25", latency=1, **L),
    }
    R = {n: inet.router(n) for n in ("home-gw", "isp-r", "core-a", "core-b", "dc-r")}
    H = {n: inet.host(n) for n in ("laptop", "phone", "resolver", "root-ns", "tld-ns", "auth-ns", "bus", "planner",
                                   "shop", "memory", "io")}
    c = inet.connect
    c(H["laptop"], "home", "192.168.1.10"); c(H["phone"], "home", "192.168.1.11"); c(R["home-gw"], "home", "192.168.1.1")
    c(R["home-gw"], "isp", "198.51.100.2"); c(R["isp-r"], "isp", "198.51.100.1"); c(H["resolver"], "isp", RESOLVER_IP)
    c(R["isp-r"], "isp-core-a", "192.0.2.1"); c(R["core-a"], "isp-core-a", "192.0.2.2")
    c(R["isp-r"], "isp-core-b", "192.0.2.5"); c(R["core-b"], "isp-core-b", "192.0.2.6")
    c(R["core-a"], "core-ab", "192.0.2.9"); c(R["core-b"], "core-ab", "192.0.2.10")
    c(R["core-a"], "core-a-dc", "192.0.2.13"); c(R["dc-r"], "core-a-dc", "192.0.2.14")
    c(R["core-b"], "core-b-dc", "192.0.2.17"); c(R["dc-r"], "core-b-dc", "192.0.2.18")
    c(R["core-a"], "dns", "198.18.0.254"); c(H["root-ns"], "dns", ROOT_IP); c(H["tld-ns"], "dns", TLD_IP); c(H["auth-ns"], "dns", AUTH_IP)
    c(R["dc-r"], "dc-front", "203.0.113.1"); c(H["bus"], "dc-front", BUS_IP); c(H["planner"], "dc-front", PLANNER_IP); c(H["shop"], "dc-front", SHOP_IP)
    c(R["dc-r"], "dc-back", "203.0.113.129"); c(H["memory"], "dc-back", MEMORY_IP); c(H["io"], "dc-back", IO_IP)
    R["home-gw"].enable_nat("198.51.100.2")
    # the datacenter firewall: only the bus may open connections to the back-end services
    R["dc-r"].acl = [AclRule("permit", src=f"{BUS_IP}/32", dst="203.0.113.128/25"),
                     AclRule("deny", dst="203.0.113.128/25", proto="tcp"),
                     AclRule("permit")]
    inet.converge()

    dns_servers = {
        "root": DnsServer(H["root-ns"], [Zone("", parse_zone(ROOT_ZONE))]),
        "tld": DnsServer(H["tld-ns"], [Zone("net", parse_zone(NET_ZONE)), Zone("com", parse_zone(COM_ZONE))]),
        "auth": DnsServer(H["auth-ns"], [Zone("sys.net", parse_zone(SYS_NET_ZONE)), Zone("shop.com", parse_zone(SHOP_ZONE))]),
    }
    resolver = Resolver(H["resolver"], [ROOT_IP])
    for name in ("laptop", "phone", "bus", "planner"):
        StubResolver(H[name], RESOLVER_IP)

    memory, io = MemoryService(H["memory"]), IoService(H["io"])
    bus = BusService(H["bus"], [BusRoute("/memory", "http://memory.sys.net", strip=True),
                                BusRoute("/skills", "http://memory.sys.net", strip=False),
                                BusRoute("/io", "http://io.sys.net", strip=True)])
    audit = AuditHook()
    bus.add_hook(audit)
    planner = PlannerService(H["planner"])
    shop = StaticSite(H["shop"], "shop.com")
    client = HttpClient(H["laptop"])
    return World(inet, R, H, resolver, dns_servers, planner, bus, memory, io, shop, audit, client)
