"""DNS on the simulated internet: zones, authoritative servers, an iterative recursive resolver with caching, and a stub.

Messages ride in UDP datagrams to port 53, encoded as compact JSON (this is NOT the RFC 1035 wire format; it keeps the
protocol readable in a packet trace).  Everything else follows the real design: a root, TLD and authoritative tier,
referrals with glue, glueless delegations, CNAME chains, NXDOMAIN vs NODATA, positive and negative caching with TTLs
on the virtual clock, and retries over lossy UDP.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Optional

from .net import Host, NetError, Packet
from .sim import Future, SimTimeout, spawn

TYPES = {"A", "NS", "CNAME", "TXT", "MX"}
MAX_CNAME_DEPTH = 8
MAX_REFERRALS = 16
NEG_TTL_MS = 30_000


class DnsError(NetError):
    def __init__(self, rcode: str, name: str = ""):
        super().__init__(f"{rcode} {name}".strip())
        self.rcode, self.name = rcode, name


class DnsFormatError(NetError):
    pass


def norm(name: str) -> str:
    return name.strip().rstrip(".").lower()


def in_zone(name: str, origin: str) -> bool:
    return origin == "" or name == origin or name.endswith("." + origin)


@dataclass(frozen=True)
class RR:
    name: str
    type: str
    ttl: int
    data: str

    def to_json(self) -> list:
        return [self.name, self.type, self.ttl, self.data]

    @staticmethod
    def from_json(x: list) -> "RR":
        if not (isinstance(x, list) and len(x) == 4):
            raise DnsFormatError("bad record")
        name, typ, ttl, data = x
        if typ not in TYPES or not isinstance(ttl, int) or not isinstance(data, str) or not isinstance(name, str):
            raise DnsFormatError("bad record")
        return RR(norm(name), typ, ttl, data)


def make_rr(name: str, typ: str, ttl: int, data: str) -> RR:
    typ = typ.upper()
    if typ not in TYPES:
        raise ValueError(f"unsupported record type {typ}")
    if ttl < 0:
        raise ValueError("negative ttl")
    if typ == "A":
        ipaddress.IPv4Address(data)
    elif typ in ("NS", "CNAME"):
        data = norm(data)
    return RR(norm(name), typ, ttl, data)


def parse_zone(text: str, origin: str = "") -> list[RR]:
    """Parse a tiny zone-file dialect: `$ORIGIN`, `$TTL`, `@`, relative names, `;` comments, quoted TXT."""
    origin = norm(origin)
    default_ttl, last_name = 300, origin
    out: list[RR] = []

    def absolute(n: str) -> str:
        if n == "@":
            return origin
        if n.endswith("."):
            return norm(n)
        return norm(f"{n}.{origin}") if origin else norm(n)

    for raw in text.splitlines():
        line = raw.split(";", 1)[0].rstrip() if '"' not in raw else raw.rstrip()
        if not line.strip():
            continue
        if line.startswith("$ORIGIN"):
            origin = norm(line.split()[1])
            continue
        if line.startswith("$TTL"):
            default_ttl = int(line.split()[1])
            continue
        starts_blank = line[0] in " \t"
        parts = line.split(None, 3 if not starts_blank else 2)
        if starts_blank:
            name = last_name
            rest = line.split()
        else:
            name = absolute(parts[0])
            last_name = name
            rest = line.split()[1:]
        ttl = default_ttl
        if rest and rest[0].isdigit():
            ttl = int(rest[0])
            rest = rest[1:]
        if rest and rest[0].upper() == "IN":
            rest = rest[1:]
        if len(rest) < 2:
            raise ValueError(f"bad zone line: {raw!r}")
        typ, data = rest[0].upper(), " ".join(rest[1:])
        if typ == "TXT":
            data = data.strip().strip('"')
        elif typ in ("NS", "CNAME"):
            data = absolute(data)
        elif typ == "MX":
            pref, target = data.split()
            data = f"{int(pref)} {absolute(target)}"
        out.append(make_rr(name, typ, ttl, data))
    return out


@dataclass
class DnsMessage:
    id: int
    qname: str
    qtype: str = "A"
    qr: bool = False
    rd: bool = False
    ra: bool = False
    aa: bool = False
    rcode: str = "NOERROR"
    answers: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    additional: list = field(default_factory=list)

    def to_bytes(self) -> bytes:
        return json.dumps({
            "id": self.id, "q": [self.qname, self.qtype], "qr": self.qr, "rd": self.rd, "ra": self.ra, "aa": self.aa,
            "rcode": self.rcode, "an": [r.to_json() for r in self.answers], "ns": [r.to_json() for r in self.authority],
            "ar": [r.to_json() for r in self.additional]}, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def from_bytes(b: bytes) -> "DnsMessage":
        try:
            d = json.loads(b.decode())
            q = d["q"]
            if not (isinstance(d["id"], int) and isinstance(q, list) and len(q) == 2 and isinstance(q[0], str)
                    and q[1] in TYPES | {"ANY"}):
                raise DnsFormatError("bad question")
            return DnsMessage(id=d["id"], qname=norm(q[0]), qtype=q[1], qr=bool(d["qr"]), rd=bool(d["rd"]),
                              ra=bool(d.get("ra", False)), aa=bool(d.get("aa", False)), rcode=str(d["rcode"]),
                              answers=[RR.from_json(x) for x in d["an"]], authority=[RR.from_json(x) for x in d["ns"]],
                              additional=[RR.from_json(x) for x in d["ar"]])
        except DnsFormatError:
            raise
        except Exception as e:  # json, key, type errors: all just a malformed datagram
            raise DnsFormatError(f"malformed dns message: {e}") from None


class Zone:
    def __init__(self, origin: str, records: list[RR]):
        self.origin = norm(origin)
        self.records: dict[str, list[RR]] = {}
        for rr in records:
            if not in_zone(rr.name, self.origin):
                raise ValueError(f"{rr.name} is outside zone {self.origin or '.'}")
            self.records.setdefault(rr.name, []).append(rr)

    def rrs(self, name: str, typ: Optional[str] = None) -> list[RR]:
        rs = self.records.get(name, [])
        return [r for r in rs if typ is None or r.type == typ]

    def delegation_for(self, qname: str) -> Optional[list[RR]]:
        """NS records of the closest zone cut strictly below the origin that covers qname."""
        labels = qname.split(".") if qname else []
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand == self.origin or not in_zone(cand, self.origin):
                break
            ns = self.rrs(cand, "NS")
            if ns:
                return ns
        return None

    def name_exists(self, name: str) -> bool:
        if name in self.records:
            return True
        return any(n.endswith("." + name) for n in self.records)  # empty non-terminal


class DnsServer:
    """Authoritative server for one or more zones on a host (UDP/53)."""

    def __init__(self, host: Host, zones: list[Zone], port: int = 53):
        self.host, self.zones, self.port = host, zones, port
        self.stats = {"queries": 0, "referrals": 0, "nxdomain": 0, "refused": 0, "formerr": 0}
        self.log: list[tuple[str, str]] = []
        host.udp_bind(port, self._on_packet)

    def find_zone(self, qname: str) -> Optional[Zone]:
        best = None
        for z in self.zones:
            if in_zone(qname, z.origin) and (best is None or len(z.origin) > len(best.origin)):
                best = z
        return best

    def _on_packet(self, p: Packet) -> None:
        try:
            q = DnsMessage.from_bytes(p.payload)
        except DnsFormatError:
            self.stats["formerr"] += 1
            r = DnsMessage(id=0, qname="", qr=True, rcode="FORMERR")
            self.host.udp_send(p.src, p.sport, r.to_bytes(), sport=self.port, src=p.dst)
            return
        if q.qr:
            return
        self.stats["queries"] += 1
        self.log.append((q.qname, q.qtype))
        r = self.answer(q)
        self.host.udp_send(p.src, p.sport, r.to_bytes(), sport=self.port, src=p.dst)

    def _glue(self, zone: Zone, ns: list[RR]) -> list[RR]:
        out = []
        for n in ns:
            if not in_zone(n.data, n.name):  # glue only for name servers inside the delegated zone (real servers omit the rest)
                continue
            for z in self.zones:
                out += [r for r in z.rrs(n.data, "A")]
        return out

    def answer(self, q: DnsMessage) -> DnsMessage:
        r = DnsMessage(id=q.id, qname=q.qname, qtype=q.qtype, qr=True, rd=q.rd)
        zone = self.find_zone(q.qname)
        if zone is None:
            r.rcode = "REFUSED"
            self.stats["refused"] += 1
            return r
        cut = zone.delegation_for(q.qname)
        if cut:
            r.authority = list(cut)
            r.additional = self._glue(zone, cut)
            self.stats["referrals"] += 1
            return r
        r.aa = True
        name, seen = q.qname, set()
        while True:
            at = zone.rrs(name)
            if not at:
                if name == q.qname and not zone.name_exists(name):
                    r.rcode = "NXDOMAIN"
                    self.stats["nxdomain"] += 1
                elif name != q.qname:
                    pass  # CNAME target missing in this zone: the resolver chases it
                return r
            want = [x for x in at if q.qtype == "ANY" or x.type == q.qtype]
            if want:
                r.answers += want
                return r
            cn = [x for x in at if x.type == "CNAME"]
            if cn and q.qtype != "CNAME":
                r.answers.append(cn[0])
                if cn[0].data in seen or len(seen) > MAX_CNAME_DEPTH:
                    return r
                seen.add(name)
                name = cn[0].data
                if not in_zone(name, zone.origin) or zone.delegation_for(name):
                    return r
                continue
            return r  # NODATA: name exists, no such type


@dataclass
class _Cached:
    expires: int
    rcode: str
    answers: list


class Resolver:
    """Recursive resolver: serves clients on UDP/53 and walks root -> TLD -> authoritative on their behalf."""

    def __init__(self, host: Host, root_hints: list[str], port: int = 53, upstream_timeout: int = 250,
                 upstream_retries: int = 3):
        self.host, self.roots, self.port = host, list(root_hints), port
        self.timeout, self.retries = upstream_timeout, upstream_retries
        self.cache: dict[tuple, _Cached] = {}
        self.cuts: dict[str, tuple[int, list[str]]] = {}
        self.stats = {"client_queries": 0, "upstream_queries": 0, "cache_hits": 0, "servfail": 0}
        host.udp_bind(port, self._on_packet)

    def flush(self) -> None:
        self.cache.clear()
        self.cuts.clear()

    # -- serving clients -------------------------------------------------------------------------------------------
    def _on_packet(self, p: Packet) -> None:
        try:
            q = DnsMessage.from_bytes(p.payload)
        except DnsFormatError:
            self.host.udp_send(p.src, p.sport, DnsMessage(id=0, qname="", qr=True, rcode="FORMERR").to_bytes(),
                               sport=self.port, src=p.dst)
            return
        if q.qr:
            return
        self.stats["client_queries"] += 1

        def run():
            rcode, answers = yield from self.resolve(q.qname, q.qtype)
            r = DnsMessage(id=q.id, qname=q.qname, qtype=q.qtype, qr=True, rd=q.rd, ra=True, rcode=rcode, answers=answers)
            self.host.udp_send(p.src, p.sport, r.to_bytes(), sport=self.port, src=p.dst)

        spawn(run())

    # -- cache -----------------------------------------------------------------------------------------------------
    def _cache_get(self, name: str, qtype: str):
        c = self.cache.get((name, qtype))
        now = self.host.clock.now
        if c is None:
            return None
        if c.expires <= now:
            del self.cache[(name, qtype)]
            return None
        left = max(1, (c.expires - now) // 1000)
        return c.rcode, [RR(a.name, a.type, min(a.ttl, left), a.data) for a in c.answers]

    def _cache_put(self, name: str, qtype: str, rcode: str, answers: list) -> None:
        if rcode in ("NXDOMAIN",) or (rcode == "NOERROR" and not answers):
            ttl_ms = NEG_TTL_MS
        elif rcode == "NOERROR":
            ttl_ms = min(a.ttl for a in answers) * 1000
        else:
            return
        if ttl_ms > 0:
            self.cache[(name, qtype)] = _Cached(self.host.clock.now + ttl_ms, rcode, answers)

    def _start_servers(self, name: str) -> list[str]:
        now = self.host.clock.now
        best, ips = -1, self.roots
        for zone, (exp, zips) in list(self.cuts.items()):
            if exp <= now:
                del self.cuts[zone]
            elif in_zone(name, zone) and len(zone) > best:
                best, ips = len(zone), zips
        return list(ips)

    # -- iterative resolution --------------------------------------------------------------------------------------
    def resolve(self, name: str, qtype: str = "A", depth: int = 0):
        """Generator.  Returns (rcode, answers)."""
        name = norm(name)
        hit = self._cache_get(name, qtype)
        if hit is not None:
            self.stats["cache_hits"] += 1
            return hit
        if depth > MAX_CNAME_DEPTH:
            self.stats["servfail"] += 1
            return "SERVFAIL", []
        rcode, answers = yield from self._iterate(name, qtype, depth)
        if rcode == "SERVFAIL":
            self.stats["servfail"] += 1
        else:
            self._cache_put(name, qtype, rcode, answers)
        return rcode, answers

    def _ask(self, servers: list[str], name: str, qtype: str):
        for s in servers:
            qid = self.host.rng.randrange(1, 65535)
            wire = DnsMessage(id=qid, qname=name, qtype=qtype).to_bytes()

            def accept(b: bytes, qid=qid) -> bool:
                try:
                    return DnsMessage.from_bytes(b).id == qid
                except DnsFormatError:
                    return False

            self.stats["upstream_queries"] += 1
            try:
                raw = yield self.host.udp_request(s, 53, wire, accept=accept, timeout=self.timeout, retries=self.retries)
            except NetError:
                continue
            except SimTimeout:
                continue
            resp = DnsMessage.from_bytes(raw)
            if resp.rcode in ("REFUSED", "SERVFAIL", "FORMERR"):
                continue
            return resp
        return None

    def _iterate(self, name: str, qtype: str, depth: int):
        servers = self._start_servers(name)
        for _ in range(MAX_REFERRALS):
            resp = yield from self._ask(servers, name, qtype)
            if resp is None:
                return "SERVFAIL", []
            if resp.rcode == "NXDOMAIN":
                return "NXDOMAIN", []
            if resp.answers:
                answers = resp.answers
                if any(a.type == qtype for a in answers) or qtype in ("CNAME", "ANY"):
                    return "NOERROR", answers
                last = answers[-1]
                if last.type == "CNAME":
                    chain = {a.name for a in answers}
                    if last.data in chain or depth >= MAX_CNAME_DEPTH:
                        return "SERVFAIL", []
                    rcode, more = yield from self.resolve(last.data, qtype, depth + 1)
                    return rcode, answers + more
                return "NOERROR", answers
            ns = [rr for rr in resp.authority if rr.type == "NS"]
            if not ns:
                return "NOERROR", []  # NODATA
            glue = {rr.name: rr.data for rr in resp.additional if rr.type == "A"}
            ips = [glue[n.data] for n in ns if n.data in glue]
            if not ips:  # glueless delegation: find the name server's address ourselves
                for n in ns[:3]:
                    rcode, ans = yield from self.resolve(n.data, "A", depth + 1)
                    ips += [a.data for a in ans if a.type == "A"]
                    if ips:
                        break
            if not ips:
                return "SERVFAIL", []
            self.cuts[ns[0].name] = (self.host.clock.now + min(n.ttl for n in ns) * 1000, ips)
            servers = ips
        return "SERVFAIL", []


class StubResolver:
    """What a host uses: ask one recursive resolver, keep a TTL cache, honour a hosts table."""

    def __init__(self, host: Host, server: str, timeout: int = 400, retries: int = 3):
        self.host, self.server, self.timeout, self.retries = host, server, timeout, retries
        self.hosts: dict[str, str] = {}
        self.cache: dict[str, tuple[int, str]] = {}
        self.stats = {"lookups": 0, "cache_hits": 0, "queries": 0}
        host.stub = self

    def query(self, name: str, qtype: str = "A") -> Future:
        """Future[DnsMessage] for one raw question (used by the dig command)."""
        qid = self.host.rng.randrange(1, 65535)
        wire = DnsMessage(id=qid, qname=norm(name), qtype=qtype, rd=True).to_bytes()

        def accept(b: bytes) -> bool:
            try:
                return DnsMessage.from_bytes(b).id == qid
            except DnsFormatError:
                return False

        out = Future()
        self.stats["queries"] += 1
        req = self.host.udp_request(self.server, 53, wire, accept=accept, timeout=self.timeout, retries=self.retries)

        def done(f: Future) -> None:
            if f.error is not None:
                out.set_error(DnsError("timeout" if isinstance(f.error, SimTimeout) else "unreachable", name))
            else:
                try:
                    out.set_result(DnsMessage.from_bytes(f.value))
                except DnsFormatError as e:
                    out.set_error(DnsError("FORMERR", name))

        req.add_done_callback(done)
        return out

    def resolve(self, name: str) -> Future:
        self.stats["lookups"] += 1
        name = norm(name)
        out = Future()
        try:
            ipaddress.IPv4Address(name)
            out.set_result(name)
            return out
        except ValueError:
            pass
        if name in self.hosts:
            out.set_result(self.hosts[name])
            return out
        c = self.cache.get(name)
        if c and c[0] > self.host.clock.now:
            self.stats["cache_hits"] += 1
            out.set_result(c[1])
            return out

        def done(f: Future) -> None:
            if f.error is not None:
                out.set_error(f.error)
                return
            m: DnsMessage = f.value
            if m.rcode != "NOERROR":
                out.set_error(DnsError(m.rcode, name))
                return
            a = [r for r in m.answers if r.type == "A"]
            if not a:
                out.set_error(DnsError("NODATA", name))
                return
            ttl = min(r.ttl for r in m.answers)
            if ttl > 0:
                self.cache[name] = (self.host.clock.now + ttl * 1000, a[-1].data)
            out.set_result(a[-1].data)

        self.query(name).add_done_callback(done)
        return out
