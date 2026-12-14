"""Layer 3 of the simulated internet: packets, segments, hosts, routers (forwarding, ACL, NAT) and the topology builder.

A *segment* is one broadcast domain with a CIDR block (a LAN, or a point-to-point /30).  Nodes attach to segments with an
address.  A node sends to the next hop on a segment; the segment applies latency, jitter, loss and MTU, then delivers.
Packets are never mutated in place: every router that changes one makes a copy, so the trace is a faithful record.
"""
from __future__ import annotations

import heapq
import ipaddress
import random
from dataclasses import dataclass, replace
from typing import Callable, Optional

from .sim import Clock, Future, SimError, SimTimeout, spawn

HEADER = 40  # bytes of IP + transport header we charge every packet

ECHO, ECHO_REPLY = "echo-request", "echo-reply"
TIME_EXCEEDED, PORT_UNREACH = "time-exceeded", "port-unreachable"
HOST_UNREACH, NET_UNREACH = "host-unreachable", "net-unreachable"
ADMIN_PROHIBITED, FRAG_NEEDED = "admin-prohibited", "frag-needed"
ICMP_ERRORS = {TIME_EXCEEDED, PORT_UNREACH, HOST_UNREACH, NET_UNREACH, ADMIN_PROHIBITED, FRAG_NEEDED}

EPHEMERAL_START = 49152


class NetError(SimError):
    pass


class NoRoute(NetError):
    pass


class IcmpError(NetError):
    def __init__(self, kind: str, source: str = ""):
        super().__init__(f"{kind} from {source}" if source else kind)
        self.kind, self.source = kind, source


class PingTimeout(NetError):
    pass


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    proto: str  # tcp | udp | icmp
    sport: int = 0
    dport: int = 0
    ttl: int = 64
    payload: bytes = b""
    flags: frozenset = frozenset()  # tcp: SYN ACK FIN RST
    seq: int = 0
    ack: int = 0
    icmp: str = ""
    ident: int = 0  # icmp echo identifier
    orig: Optional[tuple] = None  # icmp errors: (proto, src, sport, dst, dport) of the packet that caused it

    @property
    def size(self) -> int:
        return HEADER + len(self.payload)

    def describe(self) -> str:
        if self.proto == "tcp":
            fl = "|".join(sorted(self.flags, key=("SYN", "ACK", "FIN", "RST").index)) or "-"
            return (f"tcp {self.src}:{self.sport} > {self.dst}:{self.dport} [{fl}] seq={self.seq} ack={self.ack} "
                    f"len={len(self.payload)} ttl={self.ttl}")
        if self.proto == "udp":
            return f"udp {self.src}:{self.sport} > {self.dst}:{self.dport} len={len(self.payload)} ttl={self.ttl}"
        extra = f" id={self.ident}" if self.icmp in (ECHO, ECHO_REPLY) else ""
        return f"icmp {self.src} > {self.dst} {self.icmp}{extra} ttl={self.ttl}"


@dataclass
class Route:
    network: ipaddress.IPv4Network
    via: Optional[str]  # next-hop ip, None = directly connected
    iface: "Interface"
    metric: int = 0
    dynamic: bool = False


@dataclass(frozen=True)
class AclRule:
    action: str  # permit | deny
    src: Optional[str] = None  # CIDR or None = any
    dst: Optional[str] = None
    proto: Optional[str] = None
    dport: Optional[int] = None

    def matches(self, pkt: Packet) -> bool:
        if self.proto and pkt.proto != self.proto:
            return False
        if self.dport is not None and pkt.dport != self.dport:
            return False
        if self.src and ipaddress.ip_address(pkt.src) not in ipaddress.ip_network(self.src):
            return False
        if self.dst and ipaddress.ip_address(pkt.dst) not in ipaddress.ip_network(self.dst):
            return False
        return True


class Interface:
    def __init__(self, node: "Node", ip: str, segment: "Segment"):
        self.node, self.ip, self.segment = node, ip, segment

    def __repr__(self) -> str:
        return f"{self.node.name}/{self.ip}"


class Segment:
    def __init__(self, inet: "Internet", name: str, cidr: str, latency: int = 1, jitter: int = 0, loss: float = 0.0,
                 mtu: int = 1500, advertise: bool = True):
        self.inet, self.name = inet, name
        self.network = ipaddress.ip_network(cidr, strict=True)
        if not isinstance(self.network, ipaddress.IPv4Network):
            raise NetError("only IPv4 segments are supported")
        self.latency, self.jitter, self.loss, self.mtu, self.advertise = latency, jitter, loss, mtu, advertise
        self.up = True
        self.ifaces: dict[str, Interface] = {}
        self.rng = random.Random(f"{inet.seed}:{name}")
        self.stats = {"tx": 0, "delivered": 0, "lost": 0, "down": 0, "mtu": 0, "no_host": 0}

    def attach(self, node: "Node", ip: str) -> Interface:
        addr = ipaddress.ip_address(ip)
        if addr not in self.network or addr in (self.network.network_address, self.network.broadcast_address) and self.network.prefixlen < 31:
            raise NetError(f"{ip} is not a usable address in {self.network}")
        if ip in self.ifaces:
            raise NetError(f"{ip} is already used on {self.name}")
        iface = Interface(node, ip, self)
        self.ifaces[ip] = iface
        node.interfaces.append(iface)
        return iface

    def routers(self) -> list["Router"]:
        return [i.node for i in self.ifaces.values() if isinstance(i.node, Router)]

    def transmit(self, src_iface: Interface, next_hop: str, pkt: Packet) -> str:
        """Put a packet on the wire.  Returns ok | down | loss | mtu | no-host."""
        inet = self.inet
        self.stats["tx"] += 1
        target = self.ifaces.get(next_hop)
        if not self.up:
            self.stats["down"] += 1
            inet.record("drop:down", self, src_iface.node, None, pkt)
            return "down"
        if pkt.size > self.mtu:
            self.stats["mtu"] += 1
            inet.record("drop:mtu", self, src_iface.node, None, pkt)
            return "mtu"
        if target is None or not target.node.up:
            self.stats["no_host"] += 1
            inet.record("drop:no-host", self, src_iface.node, None, pkt)
            return "no-host"
        if self.loss and self.rng.random() < self.loss:
            self.stats["lost"] += 1
            inet.record("drop:loss", self, src_iface.node, target.node, pkt)
            return "loss"
        delay = self.latency + (self.rng.randint(0, self.jitter) if self.jitter else 0)
        self.stats["delivered"] += 1
        inet.record("tx", self, src_iface.node, target.node, pkt)
        inet.clock.schedule(delay, target.node.receive, pkt, target)
        return "ok"


class Node:
    def __init__(self, inet: "Internet", name: str):
        if name in inet.nodes:
            raise NetError(f"duplicate node name {name}")
        self.inet, self.name, self.up = inet, name, True
        self.interfaces: list[Interface] = []
        self.routes: list[Route] = []
        inet.nodes[name] = self

    @property
    def clock(self) -> Clock:
        return self.inet.clock

    @property
    def ip(self) -> str:
        return self.interfaces[0].ip

    def owns(self, ip: str) -> bool:
        return any(i.ip == ip for i in self.interfaces)

    def add_route(self, network: str, via: Optional[str] = None, metric: int = 0, dynamic: bool = False) -> Route:
        net = ipaddress.ip_network(network)
        iface = None
        if via is not None:
            for i in self.interfaces:
                if ipaddress.ip_address(via) in i.segment.network:
                    iface = i
                    break
            if iface is None:
                raise NetError(f"{self.name} has no interface that can reach next hop {via}")
        else:
            for i in self.interfaces:
                if i.segment.network == net:
                    iface = i
                    break
            if iface is None:
                raise NetError(f"{self.name} is not attached to {network}")
        r = Route(net, via, iface, metric, dynamic)
        self.routes.append(r)
        return r

    def lookup(self, dst: str) -> Optional[Route]:
        """Longest prefix match; ties broken by lowest metric.  Connected networks win over learned ones."""
        addr = ipaddress.ip_address(dst)
        best: Optional[tuple] = None
        cands = [Route(i.segment.network, None, i, -1) for i in self.interfaces] + self.routes
        for r in cands:
            if addr in r.network:
                key = (-r.network.prefixlen, r.metric)
                if best is None or key < best[0]:
                    best = (key, r)
        return best[1] if best else None

    # -- sending ---------------------------------------------------------------------------------------------------
    def originate(self, pkt: Packet) -> str:
        """Send a packet this node created.  Returns ok | no-route | <segment status>."""
        if not self.up:
            return "node-down"
        if self.owns(pkt.dst):
            self.clock.schedule(0, self.deliver_local, replace(pkt, src=pkt.src or pkt.dst))
            return "ok"
        route = self.lookup(pkt.dst)
        if route is None:
            return "no-route"
        if not pkt.src:
            pkt = replace(pkt, src=route.iface.ip)
        return route.iface.segment.transmit(route.iface, route.via or pkt.dst, pkt)

    def receive(self, pkt: Packet, iface: Interface) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def deliver_local(self, pkt: Packet) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def icmp_error(self, kind: str, pkt: Packet, in_iface: Optional[Interface]) -> None:
        """Tell the sender of `pkt` why it was dropped.  Never answers an ICMP error with another."""
        if pkt.proto == "icmp" and pkt.icmp in ICMP_ERRORS:
            return
        src = in_iface.ip if in_iface else (self.lookup(pkt.src).iface.ip if self.lookup(pkt.src) else self.ip)
        orig_sport = pkt.ident if pkt.proto == "icmp" else pkt.sport
        err = Packet(src=src, dst=pkt.src, proto="icmp", icmp=kind, ident=pkt.ident,
                     orig=(pkt.proto, pkt.src, orig_sport, pkt.dst, pkt.dport))
        self.originate(err)

    def reply_echo(self, pkt: Packet) -> None:
        self.originate(Packet(src=pkt.dst, dst=pkt.src, proto="icmp", icmp=ECHO_REPLY, ident=pkt.ident, seq=pkt.seq,
                              payload=pkt.payload))


class Nat:
    """Source NAT for one router: LAN side hidden behind the outside interface's address (port address translation)."""

    def __init__(self, outside: Interface, first_port: int = 40000):
        self.outside = outside
        self.out: dict[tuple, int] = {}
        self.back: dict[tuple, tuple] = {}
        self.next_port = first_port

    def _key_port(self, pkt: Packet) -> int:
        return pkt.ident if pkt.proto == "icmp" else pkt.sport

    def outbound(self, pkt: Packet) -> Packet:
        port = self._key_port(pkt)
        key = (pkt.proto, pkt.src, port)
        mapped = self.out.get(key)
        if mapped is None:
            mapped = self.next_port
            self.next_port += 1
            self.out[key] = mapped
            self.back[(pkt.proto, mapped)] = (pkt.src, port)
        if pkt.proto == "icmp":
            return replace(pkt, src=self.outside.ip, ident=mapped)
        return replace(pkt, src=self.outside.ip, sport=mapped)

    def inbound(self, pkt: Packet) -> Optional[Packet]:
        """Translate a packet addressed to the outside ip.  None = no mapping."""
        if pkt.proto == "icmp" and pkt.icmp in ICMP_ERRORS and pkt.orig:
            proto, osrc, osport, odst, odport = pkt.orig
            hit = self.back.get((proto, osport))
            if hit is None or osrc != self.outside.ip:
                return None
            return replace(pkt, dst=hit[0], orig=(proto, hit[0], hit[1], odst, odport))
        port = pkt.ident if pkt.proto == "icmp" else pkt.dport
        hit = self.back.get((pkt.proto, port))
        if hit is None:
            return None
        if pkt.proto == "icmp":
            return replace(pkt, dst=hit[0], ident=hit[1])
        return replace(pkt, dst=hit[0], dport=hit[1])


class Router(Node):
    def __init__(self, inet: "Internet", name: str):
        super().__init__(inet, name)
        self.acl: list[AclRule] = []
        self.nat: Optional[Nat] = None
        self.stats = {"forwarded": 0, "ttl_expired": 0, "no_route": 0, "acl_denied": 0, "nat_miss": 0}

    def enable_nat(self, outside_ip: str) -> Nat:
        out = next(i for i in self.interfaces if i.ip == outside_ip)
        self.nat = Nat(out)
        return self.nat

    def receive(self, pkt: Packet, iface: Interface) -> None:
        if not self.up:
            return
        was_translated = False
        if self.nat and iface is self.nat.outside and pkt.dst == iface.ip:
            translated = self.nat.inbound(pkt)
            if translated is not None:
                pkt, was_translated = translated, True
            elif not (pkt.proto == "icmp" and pkt.icmp == ECHO):
                self.stats["nat_miss"] += 1
                return
        if self.owns(pkt.dst):
            self.deliver_local(pkt)
            return
        self.forward(pkt, iface, was_translated)

    def deliver_local(self, pkt: Packet) -> None:
        if pkt.proto == "icmp" and pkt.icmp == ECHO:
            self.reply_echo(pkt)

    def forward(self, pkt: Packet, in_iface: Interface, was_translated: bool = False) -> None:
        if pkt.ttl <= 1:
            self.stats["ttl_expired"] += 1
            self.icmp_error(TIME_EXCEEDED, pkt, in_iface)
            return
        pkt = replace(pkt, ttl=pkt.ttl - 1)
        for rule in self.acl:
            if rule.matches(pkt):
                if rule.action == "deny":
                    self.stats["acl_denied"] += 1
                    self.inet.record("drop:acl", in_iface.segment, self, None, pkt)
                    self.icmp_error(ADMIN_PROHIBITED, pkt, in_iface)
                    return
                break
        route = self.lookup(pkt.dst)
        if route is None:
            self.stats["no_route"] += 1
            self.icmp_error(NET_UNREACH, pkt, in_iface)
            return
        if self.nat and route.iface is self.nat.outside and in_iface is not self.nat.outside:
            pkt = self.nat.outbound(pkt)
        if self.nat and in_iface is self.nat.outside and route.iface is not self.nat.outside and not was_translated:
            self.stats["nat_miss"] += 1  # nothing from outside may be forwarded into the NATed network
            return
        status = route.iface.segment.transmit(route.iface, route.via or pkt.dst, pkt)
        if status == "ok":
            self.stats["forwarded"] += 1
        elif status == "no-host":
            self.icmp_error(HOST_UNREACH, pkt, in_iface)
        elif status == "mtu":
            self.icmp_error(FRAG_NEEDED, pkt, in_iface)


@dataclass
class PingReply:
    src: str
    rtt: int
    ttl: int


@dataclass
class Hop:
    ttl: int
    ip: Optional[str]
    rtt: Optional[int]
    reached: bool = False


class Host(Node):
    def __init__(self, inet: "Internet", name: str):
        super().__init__(inet, name)
        from .tcp import TcpStack  # local import: tcp needs Packet from this module

        self.rng = random.Random(f"{inet.seed}:host:{name}")
        self.gateway: Optional[str] = None
        self.auto_gateway = True
        self.udp_ports: dict[int, Callable[[Packet], None]] = {}
        self.icmp_waiters: dict[tuple, Callable[[Packet], None]] = {}
        self._next_port = EPHEMERAL_START
        self._next_ident = 1
        self.tcp = TcpStack(self)
        self.stub = None  # set by dns.StubResolver
        self.stats = {"udp_rx": 0, "udp_tx": 0, "port_unreach": 0}

    # -- ports -----------------------------------------------------------------------------------------------------
    def ephemeral_port(self) -> int:
        for _ in range(65536 - EPHEMERAL_START):
            p = self._next_port
            self._next_port = EPHEMERAL_START if p >= 65535 else p + 1
            if p not in self.udp_ports and not self.tcp.port_in_use(p):
                return p
        raise NetError("no free ephemeral ports")

    # -- receive ---------------------------------------------------------------------------------------------------
    def receive(self, pkt: Packet, iface: Interface) -> None:
        if self.up and self.owns(pkt.dst):
            self.deliver_local(pkt)

    def deliver_local(self, pkt: Packet) -> None:
        if not self.up:
            return
        if pkt.proto == "icmp":
            if pkt.icmp == ECHO:
                self.reply_echo(pkt)
            elif pkt.icmp == ECHO_REPLY:
                cb = self.icmp_waiters.pop(("icmp", pkt.ident), None)
                if cb:
                    cb(pkt)
            elif pkt.orig:
                proto, osrc, osport, odst, odport = pkt.orig
                if proto == "tcp":
                    self.tcp.icmp_error(pkt)
                else:
                    cb = self.icmp_waiters.pop((proto, osport), None)
                    if cb:
                        cb(pkt)
        elif pkt.proto == "udp":
            handler = self.udp_ports.get(pkt.dport)
            if handler is None:
                self.stats["port_unreach"] += 1
                self.icmp_error(PORT_UNREACH, pkt, None)
            else:
                self.stats["udp_rx"] += 1
                handler(pkt)
        elif pkt.proto == "tcp":
            self.tcp.rx(pkt)

    # -- udp -------------------------------------------------------------------------------------------------------
    def udp_bind(self, port: int, handler: Callable[[Packet], None]) -> None:
        if port in self.udp_ports:
            raise NetError(f"udp port {port} already bound on {self.name}")
        self.udp_ports[port] = handler

    def udp_unbind(self, port: int) -> None:
        self.udp_ports.pop(port, None)

    def udp_send(self, dst: str, dport: int, payload: bytes, sport: Optional[int] = None, ttl: int = 64,
                 src: str = "") -> str:
        self.stats["udp_tx"] += 1
        return self.originate(Packet(src=src, dst=dst, proto="udp", sport=sport or self.ephemeral_port(), dport=dport,
                                     ttl=ttl, payload=payload))

    def udp_request(self, dst: str, dport: int, payload: bytes, accept: Callable[[bytes], bool] = lambda b: True,
                    timeout: int = 300, retries: int = 2) -> Future:
        """Send a datagram and wait for a reply from (dst, dport); resend on silence.  Fails with SimTimeout."""
        out = Future()
        sport = self.ephemeral_port()
        state = {"left": retries + 1, "timer": None}

        def cleanup() -> None:
            self.udp_unbind(sport)
            self.icmp_waiters.pop(("udp", sport), None)
            if state["timer"]:
                state["timer"].cancel()

        def on_reply(p: Packet) -> None:
            if p.src == dst and p.sport == dport and accept(p.payload):
                cleanup()
                out.set_result(p.payload)

        def on_icmp(p: Packet) -> None:
            cleanup()
            out.set_error(IcmpError(p.icmp, p.src))

        def attempt() -> None:
            if out.done:
                return
            if state["left"] == 0:
                cleanup()
                out.set_error(SimTimeout(f"no reply from {dst}:{dport}"))
                return
            state["left"] -= 1
            self.icmp_waiters[("udp", sport)] = on_icmp
            status = self.udp_send(dst, dport, payload, sport=sport)
            if status == "no-route":
                cleanup()
                out.set_error(NoRoute(f"{self.name} has no route to {dst}"))
                return
            if status == "no-host":
                cleanup()
                out.set_error(IcmpError(HOST_UNREACH, self.ip))
                return
            state["timer"] = self.clock.schedule(timeout, attempt)

        self.udp_ports[sport] = on_reply
        attempt()
        return out

    # -- ping / traceroute -----------------------------------------------------------------------------------------
    def ping(self, dst: str, timeout: int = 2000, ttl: int = 64) -> Future:
        out = Future()
        ident = self._next_ident
        self._next_ident += 1
        t0 = self.clock.now
        timer = self.clock.schedule(timeout, lambda: (self.icmp_waiters.pop(("icmp", ident), None),
                                                      out.set_error(PingTimeout(f"no reply from {dst}"))))

        def on_reply(p: Packet) -> None:
            timer.cancel()
            if p.icmp == ECHO_REPLY:
                out.set_result(PingReply(p.src, self.clock.now - t0, p.ttl))
            else:
                out.set_error(IcmpError(p.icmp, p.src))

        self.icmp_waiters[("icmp", ident)] = on_reply
        status = self.originate(Packet(src="", dst=dst, proto="icmp", icmp=ECHO, ident=ident, ttl=ttl, payload=b"x" * 32))
        if status in ("no-route", "no-host"):
            timer.cancel()
            self.icmp_waiters.pop(("icmp", ident), None)
            out.set_error(NoRoute(f"{self.name} has no route to {dst}") if status == "no-route" else IcmpError(HOST_UNREACH, self.ip))
        return out

    def _icmp_waiter_for(self, key: tuple) -> Future:
        f = Future()
        self.icmp_waiters[key] = lambda p: f.set_result(p)
        return f

    def traceroute(self, dst: str, max_hops: int = 16, timeout: int = 1000) -> Future:
        def run():
            hops: list[Hop] = []
            for ttl in range(1, max_hops + 1):
                sport = self.ephemeral_port()
                self.udp_ports[sport] = lambda p: None  # reserve the port
                fut = self._icmp_waiter_for(("udp", sport))
                t0 = self.clock.now
                timer = self.clock.schedule(timeout, lambda s=sport: (self.icmp_waiters.pop(("udp", s), None), fut.set_result(None)))
                status = self.udp_send(dst, 33434 + ttl, b"trace", sport=sport, ttl=ttl)
                if status == "no-route":
                    timer.cancel()
                    self.udp_unbind(sport)
                    raise NoRoute(f"{self.name} has no route to {dst}")
                reply = yield fut
                timer.cancel()
                self.udp_unbind(sport)
                if reply is None:
                    hops.append(Hop(ttl, None, None))
                    continue
                reached = reply.icmp != TIME_EXCEEDED
                hops.append(Hop(ttl, reply.src, self.clock.now - t0, reached))
                if reached:
                    break
            return hops

        return spawn(run())

    def resolve(self, name: str) -> Future:
        if self.stub is None:
            raise NetError(f"{self.name} has no resolver configured")
        return self.stub.resolve(name)


class Internet:
    """The whole simulated world: clock, nodes, segments, trace, and static topology helpers."""

    MAX_TRACE = 400_000

    def __init__(self, seed: int = 1):
        self.seed = seed
        self.clock = Clock()
        self.nodes: dict[str, Node] = {}
        self.segments: dict[str, Segment] = {}
        self.trace: list[tuple] = []
        self.tracing = True
        self.taps: list[Callable[[str, Segment, Optional[Node], Optional[Node], Packet], None]] = []

    # -- building --------------------------------------------------------------------------------------------------
    def host(self, name: str) -> Host:
        return Host(self, name)

    def router(self, name: str) -> Router:
        return Router(self, name)

    def segment(self, name: str, cidr: str, **kw) -> Segment:
        if name in self.segments:
            raise NetError(f"duplicate segment {name}")
        seg = Segment(self, name, cidr, **kw)
        self.segments[name] = seg
        return seg

    def connect(self, node: Node, segment: Segment | str, ip: str) -> Interface:
        seg = self.segments[segment] if isinstance(segment, str) else segment
        return seg.attach(node, ip)

    # -- recording -------------------------------------------------------------------------------------------------
    def record(self, event: str, seg: Segment, src: Optional[Node], dst: Optional[Node], pkt: Packet) -> None:
        if self.tracing and len(self.trace) < self.MAX_TRACE:
            self.trace.append((self.clock.now, event, seg.name, src.name if src else "", dst.name if dst else "", pkt))
        for tap in self.taps:
            tap(event, seg, src, dst, pkt)

    def format_trace(self, predicate: Callable[[Packet], bool] = lambda p: True, events: tuple = ("tx",), limit: int = 0) -> str:
        lines = []
        for t, ev, seg, a, b, pkt in self.trace:
            if ev in events and predicate(pkt):
                lines.append(f"{t:>7}ms  {seg:<12} {a:>10} -> {b:<10} {pkt.describe()}" if ev == "tx"
                             else f"{t:>7}ms  {seg:<12} {a:>10} xx {ev:<14} {pkt.describe()}")
        return "\n".join(lines[:limit] if limit else lines)

    def trace_digest(self) -> str:
        import hashlib

        h = hashlib.sha256()
        for t, ev, seg, a, b, pkt in self.trace:
            flags = ",".join(sorted(pkt.flags))  # a frozenset's repr depends on PYTHONHASHSEED; this does not
            h.update(f"{t}|{ev}|{seg}|{a}|{b}|{pkt.describe()}|{flags}|{pkt.ident}|{pkt.orig}|".encode() + pkt.payload + b"\n")
        return h.hexdigest()

    # -- routing ---------------------------------------------------------------------------------------------------
    def converge(self) -> None:
        """Link-state style convergence: every router learns the cheapest path to every advertised segment.

        Cost of crossing a segment is its latency + 1.  Segments that are down and routers that are down are skipped,
        so calling this again after a failure re-routes around it.  Hosts get the lowest-addressed live router on their
        segment as default gateway (unless a gateway was set by hand).
        """
        routers = [n for n in self.nodes.values() if isinstance(n, Router)]
        for n in self.nodes.values():
            n.routes = [r for r in n.routes if not r.dynamic]
        for r in routers:
            if not r.up:
                continue
            best: dict[str, tuple] = {}  # segment name -> (cost, out iface, next hop ip)
            heap: list[tuple] = []
            tie = 0
            for i in r.interfaces:
                if i.segment.up:
                    tie += 1
                    heapq.heappush(heap, (i.segment.latency + 1, i.segment.name, tie, i, None, i.segment))
            while heap:
                cost, _, _, out_iface, nh, seg = heapq.heappop(heap)
                if seg.name in best:
                    continue
                best[seg.name] = (cost, out_iface, nh)
                for other in sorted(seg.routers(), key=lambda x: x.name):
                    if other is r or not other.up:
                        continue
                    for oi in other.interfaces:
                        if oi.segment is seg:
                            hop_ip = nh or oi.ip
                            break
                    for j in other.interfaces:
                        if j.segment.up and j.segment.name not in best:
                            tie += 1
                            heapq.heappush(heap, (cost + j.segment.latency + 1, j.segment.name, tie, out_iface, hop_ip, j.segment))
            attached = {i.segment.name for i in r.interfaces}
            for sname, (cost, out_iface, nh) in best.items():
                seg = self.segments[sname]
                if sname in attached or nh is None or not seg.advertise:
                    continue
                r.routes.append(Route(seg.network, nh, out_iface, cost, dynamic=True))
        for n in self.nodes.values():
            if isinstance(n, Host) and n.auto_gateway:
                gws = []
                for i in n.interfaces:
                    cands = []
                    for rt in i.segment.routers():
                        if rt.up and i.segment.up:
                            cands.append((ipaddress.ip_address(next(x.ip for x in rt.interfaces if x.segment is i.segment)), rt))
                    for addr, rt in sorted(cands, key=lambda c: c[0]):
                        gws.append((i, str(addr)))
                if gws:
                    n.gateway = gws[0][1]
                    n.routes.append(Route(ipaddress.ip_network("0.0.0.0/0"), gws[0][1], gws[0][0], 100, dynamic=True))

    # -- running ---------------------------------------------------------------------------------------------------
    def wait(self, fut: Future, timeout_ms: int = 120_000):
        """Drive the clock until `fut` resolves; return its value or raise its error."""
        self.clock.run_until(lambda: fut.done, timeout_ms)
        return fut.result()

    def settle(self, ms: int = 5000) -> None:
        self.clock.run_for(ms)
