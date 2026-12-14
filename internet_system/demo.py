"""End-to-end demo with numbered checks.  Everything runs on the simulated internet, inside an offline guard that
makes any real socket call raise:

    laptop --(NAT)--> home-gw --> isp-r --> core-a / core-b --> dc-r (firewall) --> bus --> planner / memory / io

The system's parts are services on that network.  DNS, routing, TCP and HTTP are all simulated, deterministic and offline.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from typing import Optional

from .dns import DnsError
from .net import IcmpError
from .offline import offline_guard
from .services import DenyHook
from .sim import SimError
from .tcp import ConnectionTimeout
from .web import HttpClient, Request, chunked
from .world import BUS_IP, MEMORY_IP, PLANNER_IP, World, build_world

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Checks:
    def __init__(self, out):
        self.n, self.out, self.failed = 0, out, []

    def __call__(self, label: str, ok: bool, detail: str = "") -> bool:
        self.n += 1
        self.out(f"[{self.n:>2}] {'PASS' if ok else 'FAIL'}  {label}" + (f"   {detail}" if detail else ""))
        if not ok:
            self.failed.append(label)
        return ok


def attempt(w: World, fut, timeout: int = 120_000):
    """(True, value) or (False, error) for a future, driving the virtual clock."""
    try:
        return True, w.inet.wait(fut, timeout)
    except (SimError, Exception) as e:  # the demo reports errors as data
        return False, e


def raw_exchange(w: World, host, ip: str, data: bytes, settle_ms: int = 3000) -> bytes:
    """Open a TCP connection, send raw bytes, return everything the server sends until it closes (or settle_ms)."""
    got = bytearray()
    conn = w.inet.wait(host.tcp.connect_future(ip, 80))
    conn.on_data = lambda d: got.extend(d)
    conn.on_eof = lambda: conn.close()
    conn.on_close = lambda e: None
    conn.send(data)
    w.clock.run_for(settle_ms)
    return bytes(got)


def run_demo(outdir: Optional[str] = None, out=print) -> dict:
    outdir = outdir or os.path.join(ROOT, "artifacts")
    os.makedirs(outdir, exist_ok=True)
    check = Checks(out)
    res: dict = {}
    with offline_guard() as guard:
        _run(check, out, outdir, res)
        check("no real socket was opened anywhere (offline guard saw zero attempts)", not guard.attempts,
              f"attempts={len(guard.attempts)}")
    res["failed"] = check.failed
    res["checks"] = check.n
    out("-" * 100)
    out(f"{check.n - len(check.failed)}/{check.n} checks passed")
    return res


def _run(check: Checks, out, outdir: str, res: dict) -> None:
    w = build_world(seed=1)
    inet, lap, ph = w.inet, w.laptop, w.hosts["phone"]
    out(f"simulated internet: {len(inet.nodes)} nodes, {len(inet.segments)} segments; services at "
        f"bus.sys.net planner.sys.net memory.sys.net io.sys.net   (nothing below touches a real network)")
    out("-" * 100)

    # ---------------------------------------------------------------- 1. the network itself
    check("home hosts get a gateway, private space is not routed in the core",
          lap.gateway == "192.168.1.1" and w.routers["isp-r"].lookup("192.168.1.10") is None,
          f"gateway={lap.gateway}")
    ok, r = attempt(w, lap.ping(PLANNER_IP))
    check("ping crosses NAT and 4 routers (ttl 64 -> 60)", ok and r.ttl == 60 and r.src == PLANNER_IP, f"rtt={r.rtt if ok else r}ms")
    ok, hops = attempt(w, lap.traceroute(PLANNER_IP))
    check("traceroute lists every router in order and reaches the planner",
          ok and [h.ip for h in hops] == ["192.168.1.1", "198.51.100.1", "192.0.2.2", "192.0.2.14", PLANNER_IP] and hops[-1].reached,
          " > ".join(h.ip or "*" for h in hops) if ok else str(hops))

    # ---------------------------------------------------------------- 2. DNS
    ok, ip = attempt(w, lap.resolve("planner.sys.net"))
    stats = w.resolver.stats
    check("cold lookup walks root -> .net -> sys.net (3 upstream queries)",
          ok and ip == PLANNER_IP and stats["upstream_queries"] == 3
          and [s.stats["queries"] for s in w.dns_servers.values()] == [1, 1, 1], f"{ip} upstream={stats['upstream_queries']}")
    ok, ip2 = attempt(w, ph.resolve("planner.sys.net"))
    check("a second host gets the answer from the resolver cache (no new upstream query)",
          ok and ip2 == ip and stats["upstream_queries"] == 3 and stats["cache_hits"] == 1)
    before = stats["upstream_queries"]
    ok, mip = attempt(w, lap.resolve("memory.sys.net"))
    check("the cached delegation sends the next name straight to the sys.net server (1 query)",
          ok and mip == MEMORY_IP and stats["upstream_queries"] == before + 1)
    ok, m = attempt(w, lap.stub.query("agent.sys.net"))
    chain = [(r.type, r.data) for r in m.answers] if ok else []
    check("CNAME chain agent -> www -> planner is followed", ok and chain == [("CNAME", "www.sys.net"), ("CNAME", "planner.sys.net"), ("A", PLANNER_IP)],
          " > ".join(d for _, d in chain))
    before = stats["upstream_queries"]
    ok1, e1 = attempt(w, lap.resolve("nothing.sys.net"))
    mid = stats["upstream_queries"]
    ok2, e2 = attempt(w, ph.resolve("nothing.sys.net"))
    check("NXDOMAIN is reported, then answered from the negative cache",
          not ok1 and isinstance(e1, DnsError) and e1.rcode == "NXDOMAIN" and not ok2 and stats["upstream_queries"] == mid > before)
    ok, sip = attempt(w, lap.resolve("www.shop.com"))
    check("a glueless delegation (shop.com -> ns1.sys.net) is resolved by looking up the name server first",
          ok and sip == "203.0.113.12")
    ok, t = attempt(w, lap.stub.query("_system.sys.net", "TXT"))
    check("TXT records are served", ok and t.answers and t.answers[0].data == "system-on-the-internet v0.1")
    before = stats["upstream_queries"]
    w.clock.run_for(301_000)
    ok, ip3 = attempt(w, lap.resolve("planner.sys.net"))
    check("after the 300 s TTL the cache expires and the name is looked up again",
          ok and ip3 == PLANNER_IP and stats["upstream_queries"] > before)

    # ---------------------------------------------------------------- 3. TCP and HTTP
    start = len(inet.trace)
    resp = w.get("http://planner.sys.net/health")
    flags = [(p.flags, p.dport) for _, ev, seg, _, _, p in inet.trace[start:] if ev == "tx" and seg == "home" and p.proto == "tcp" and p.src == "192.168.1.10"]
    check("GET /health: 200 over a real handshake (SYN, then ACK) and an orderly FIN close",
          resp.status == 200 and resp.json()["service"] == "planner" and frozenset({"SYN"}) == flags[0][0]
          and any("FIN" in f for f, _ in flags), f"{resp.status} in {resp.elapsed_ms} ms")
    inet.settle(2000)
    check("no connection is left open on either side after the close",
          not lap.tcp.conns and not w.hosts["planner"].tcp.conns and not w.hosts["bus"].tcp.conns)
    check("the planner sees the NAT address, never the laptop's private one",
          w.planner.last_peer is None or w.planner.last_peer[0] != "192.168.1.10")
    r302 = w.get("http://planner.sys.net/")
    check("GET / redirects (302) to /status, which reports all four parts healthy",
          len(r302.history) == 1 and r302.url.endswith("/status") and r302.json()["ok"] is True
          and set(r302.json()["parts"]) == {"planner", "bus", "memory", "io"})
    check("planner saw the laptop as its NAT address 198.51.100.2", w.planner.last_peer and w.planner.last_peer[0] == "198.51.100.2",
          str(w.planner.last_peer))
    rs = w.get("http://shop.com/")
    check("a redirect across names is followed (shop.com -> www.shop.com)", rs.status == 200 and len(rs.history) == 1 and "welcome" in rs.text())
    r404, r405 = w.get("http://planner.sys.net/nope"), w.request("DELETE", "http://planner.sys.net/health")
    check("unknown path is 404, wrong method is 405 with an Allow header", r404.status == 404 and r405.status == 405 and r405.headers.get("allow") == "GET")

    # ---------------------------------------------------------------- 4. the system: every call crosses the network
    start = len(inet.trace)
    o = w.run("echo hello from the internet")
    check("echo: laptop -> planner -> bus -> io -> back", o["ok"] and o["output"] == "hello from the internet", o["output"])
    o = w.run("remember the sky is blue then remember grass is green then recall sky")
    check("remember x2 then recall, in one goal joined with 'then'",
          o["ok"] and [s["action"] for s in o["plan"]] == ["memory.remember", "memory.remember", "memory.recall"]
          and o["results"][2]["output"] == "the sky is blue")
    o = w.run("write hello disk to notes/a.txt then read notes/a.txt")
    check("file connector: write then read back a file", o["ok"] and o["results"][1]["output"] == "hello disk"
          and w.io.files["notes/a.txt"] == b"hello disk")
    o = w.run("list skills then list connectors")
    check("lists skills (memory.sys.net) and connectors (io.sys.net)",
          o["ok"] and "sha256" in o["results"][0]["output"] and o["results"][1]["output"] == "echo, file")
    o = w.run("run sha256 abc")
    check("run a skill: sha256 matches hashlib", o["ok"] and o["output"] == hashlib.sha256(b"abc").hexdigest())
    o = w.run("reverse stressed")
    check("a bare skill name is recognised from the live skill list", o["ok"] and o["output"] == "desserts"
          and o["plan"][0]["action"] == "skill.run")
    o = w.run("tell me a story")
    check("an unknown goal falls back to the echo connector like System on an Agent", o["ok"] and o["output"] == "tell me a story")
    check("only the bus ever talks to memory.sys.net and io.sys.net",
          {p for _, p, *_ in w.memory.server.log} == {BUS_IP} and {p for _, p, *_ in w.io.server.log} == {BUS_IP})
    check("the bus audit hook saw every step going out and every answer coming back",
          sum(1 for e in w.audit.events if e[0] == "before") == sum(1 for e in w.audit.events if e[0] == "after") >= 10)
    st = w.get("http://bus.sys.net/bus/stats").json()
    check("per-route bus stats are kept", st["routes"]["/memory"]["requests"] >= 3 and st["routes"]["/io"]["requests"] >= 4,
          f"memory={st['routes']['/memory']['requests']} io={st['routes']['/io']['requests']} skills={st['routes']['/skills']['requests']}")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "wire_sample.txt"), "w") as f:
        f.write("# one 'echo' goal on the simulated internet (laptop 192.168.1.10 behind NAT)\n\n")
        inet.settle(3000)
        s0 = len(inet.trace)
        w.run("echo wire sample")
        inet.settle(3000)
        wanted = [e for e in inet.trace[s0:] if e[1] == "tx" and e[5].proto == "tcp" and e[2] in ("home", "dc-front", "dc-back")]
        f.write("\n".join(f"{t:>6}ms {seg:<9} {a:>7} -> {b:<7} {p.describe()}" for t, ev, seg, a, b, p in wanted) + "\n\n")
        f.write(Request("POST", "/run", headers=_hdr("planner.sys.net"), body=b"echo wire sample").to_bytes().decode() + "\n")
    check("a wire sample (packets plus the HTTP text) was written", os.path.getsize(os.path.join(outdir, "wire_sample.txt")) > 500)

    # ---------------------------------------------------------------- 5. security properties of the topology
    ok, e = attempt(w, w.client.get(f"http://{MEMORY_IP}/health"))
    check("firewall: the laptop cannot reach memory directly (ICMP admin-prohibited)", not ok and isinstance(e, IcmpError) and e.kind == "admin-prohibited", str(e))
    pc = HttpClient(w.hosts["planner"])
    ok, e = attempt(w, pc.get(f"http://{MEMORY_IP}/health"))
    check("firewall: even the planner host cannot bypass the bus", not ok and isinstance(e, IcmpError))
    check("the datacenter router counted the denied connections", w.routers["dc-r"].stats["acl_denied"] >= 2, str(w.routers["dc-r"].stats["acl_denied"]))
    o = w.run("read ../../etc/passwd")
    check("path traversal is refused by the file connector (400) and the plan reports it",
          not o["ok"] and "400" in o["error"] and o["results"][0]["ok"] is False)
    w.bus.add_hook(DenyHook(r"/files/secret"))
    o = w.run("write top secret to secret/plan.txt")
    deny_ok = not o["ok"] and "403" in o["error"] and "secret/plan.txt" not in w.io.files
    w.bus.hooks.pop()
    o2 = w.run("write now allowed to secret/plan.txt")
    check("a bus hook (add-on) can veto a step; removing it restores the step", deny_ok and o2["ok"])
    r508 = w.request("GET", "http://bus.sys.net/io/files", headers={"Via": "1.1 bus.sys.net"})
    check("the bus refuses a request that already passed through it (loop detection, 508)", r508.status == 508)
    big = w.request("PUT", "http://bus.sys.net/io/files/huge.bin", body=b"x" * (130 * 1024))
    check("a body over the file limit is refused by the connector (413) and nothing is stored",
          big.status == 413 and "huge.bin" not in w.io.files)

    # ---------------------------------------------------------------- 6. transport robustness
    blob = ("lorem ipsum dolor sit amet " * 2200).rstrip()
    start = len(inet.trace)
    o = w.run(f"write {blob} to big/blob.txt")
    got = w.io.files.get("big/blob.txt", b"")
    segs = sum(1 for e in inet.trace[start:] if e[1] == "tx" and e[2] == "home" and e[5].proto == "tcp" and e[5].payload)
    check("a 59 KB goal crosses 3 TCP connections intact (sha256 equal)",
          o["ok"] and hashlib.sha256(got).hexdigest() == hashlib.sha256(blob.encode()).hexdigest() and segs >= 60, f"{len(got)} bytes, {segs} data segments on the home link")
    conns0, reqs0 = w.planner.server.stats["connections"], w.planner.server.stats["requests"]
    two = (Request("GET", "/health", _hdr("planner.sys.net")).to_bytes()
           + Request("GET", "/health", _hdr("planner.sys.net", close=True)).to_bytes())
    raw = raw_exchange(w, lap, PLANNER_IP, two)
    check("keep-alive + pipelining: two requests, one connection, two responses in order",
          raw.count(b"HTTP/1.1 200 OK") == 2 and w.planner.server.stats["connections"] == conns0 + 1
          and w.planner.server.stats["requests"] == reqs0 + 2)
    body = b"echo sent in chunks"
    head = Request("POST", "/run", _hdr("planner.sys.net", close=True, extra=[("Transfer-Encoding", "chunked")])).to_bytes()
    raw = raw_exchange(w, lap, PLANNER_IP, head + chunked(body, 5))
    check("a Transfer-Encoding: chunked request body is decoded", b"sent in chunks" in raw and b" 200 " in raw.split(b"\r\n")[0])
    raw = raw_exchange(w, lap, PLANNER_IP, b"THIS IS NOT HTTP\r\n\r\n")
    ok_after = w.get("http://planner.sys.net/health").status == 200
    check("a malformed request gets 400 and the server keeps serving", raw.startswith(b"HTTP/1.1 400") and ok_after)
    smug = Request("POST", "/run", _hdr("planner.sys.net", close=True, extra=[("Transfer-Encoding", "chunked"), ("Content-Length", "4")])).to_bytes() + b"0\r\n\r\n"
    raw = raw_exchange(w, lap, PLANNER_IP, smug)
    check("Content-Length together with Transfer-Encoding is refused (request-smuggling guard)", raw.startswith(b"HTTP/1.1 400"))
    pcli = HttpClient(ph)
    futs = [w.client.post("http://planner.sys.net/run", body=f"echo laptop {i}") for i in range(3)] + \
           [pcli.post("http://planner.sys.net/run", body=f"echo phone {i}") for i in range(3)]
    w.clock.run_until(lambda: all(f.done for f in futs))
    outs = sorted(f.result().json()["output"] for f in futs)
    check("six concurrent goals from two NATed hosts all complete correctly",
          outs == sorted([f"laptop {i}" for i in range(3)] + [f"phone {i}" for i in range(3)]))
    ok, e = attempt(w, w.client.get("https://planner.sys.net/health"))
    check("https:// is refused (TLS is not simulated) instead of silently downgraded", not ok and "TLS" in str(e))

    # ---------------------------------------------------------------- 7. failures
    lw = build_world(seed=7, loss=0.08)
    outs = [lw.run(f"remember fact number {i} then recall number {i}")["output"].splitlines()[-1] for i in range(4)]
    lost = sum(s.stats["lost"] for s in lw.inet.segments.values())
    check("with 8% packet loss on the core, goals still finish correctly (retransmission, DNS retries)",
          outs == [f"fact number {i}" for i in range(4)] and lost > 0, f"{lost} packets lost and recovered")
    ok, hops = attempt(w, lap.traceroute(PLANNER_IP))
    primary = [h.ip for h in hops]
    w.fail("core-a-dc")
    ok, hops = attempt(w, lap.traceroute(PLANNER_IP))
    backup = [h.ip for h in hops] if ok else []
    o = w.run("echo over the backup path")
    check("link failure: routers reconverge, traffic moves to the second backbone path",
          "192.0.2.2" in primary and "192.0.2.6" in backup and "192.0.2.18" in backup and o["ok"], " > ".join(backup))
    w.restore("core-a-dc")
    ok, hops = attempt(w, lap.traceroute(PLANNER_IP))
    check("the link comes back and the cheaper primary path is used again", ok and "192.0.2.2" in [h.ip for h in hops])
    w.fail("core-a-dc", "core-b-dc")
    t0 = w.clock.now
    ok, e = attempt(w, w.client.get("http://planner.sys.net/health"))
    check("both datacenter links down: the client fails fast with net-unreachable, it does not hang",
          not ok and isinstance(e, IcmpError) and e.kind == "net-unreachable" and w.clock.now - t0 < 2000, f"{w.clock.now - t0} ms")
    w.restore("core-a-dc", "core-b-dc")
    w.set_loss(1.0, "core-a-dc", "core-b-dc")  # a black hole: packets vanish without any ICMP
    t0 = w.clock.now
    ok, e = attempt(w, w.client.get("http://planner.sys.net/health"))
    check("a black hole is silent: SYNs are retried with backoff, then the connect times out",
          not ok and isinstance(e, ConnectionTimeout) and w.clock.now - t0 > 3000, f"{type(e).__name__} after {w.clock.now - t0} ms")
    w.set_loss(0.0, "core-a-dc", "core-b-dc")
    check("when the black hole clears the very next request works", w.get("http://planner.sys.net/health").status == 200)
    w.resolver.host.up = False
    ok, e = attempt(w, ph.resolve("io.sys.net"))
    resolver_down = not ok and isinstance(e, DnsError) and e.rcode == "timeout"
    w.resolver.host.up = True
    ok, ipx = attempt(w, ph.resolve("io.sys.net"))
    check("resolver outage: lookups time out cleanly, then work again", resolver_down and ok)
    w.hosts["memory"].up = False
    o = w.run("remember this while memory is down")
    w.hosts["memory"].up = True
    down_ok = o["ok"] is False and ("502" in o["error"] or "504" in o["error"])
    o2 = w.run("remember and now it is back")
    check("a dead back-end becomes a 502/504 from the bus and a failed step, not a crash", down_ok, o["error"][:60] if "error" in o else "")
    check("the planner recovers once the back-end returns", o2["ok"])

    # ---------------------------------------------------------------- 8. determinism, sandbox
    a, b, c = build_world(seed=5, loss=0.03), build_world(seed=5, loss=0.03), build_world(seed=6, loss=0.03)
    for x in (a, b, c):
        x.run("echo same goal then remember same fact")
    check("same seed => byte-identical packet trace; different seed => different trace",
          a.inet.trace_digest() == b.inet.trace_digest() != c.inet.trace_digest(), a.inet.trace_digest()[:16])
    errs = [*w.planner.server.errors, *w.bus.server.errors, *w.memory.server.errors, *w.io.server.errors]
    check("no service handler crashed during the whole demo", not errs, f"errors={len(errs)}")
    res["world"] = w


def _hdr(host: str, close: bool = False, extra=()):
    from .web import Headers
    h = Headers([("Host", host), ("User-Agent", "demo-raw/1.0")])
    if close:
        h.add("Connection", "close")
    for k, v in extra:
        h.add(k, v)
    return h


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="demo")
    ap.add_argument("outdir", nargs="?")
    ap.add_argument("--outdir", dest="outdir2")
    a = ap.parse_args(argv)
    res = run_demo(a.outdir2 or a.outdir)
    return 0 if not res["failed"] else 1
